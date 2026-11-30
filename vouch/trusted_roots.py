"""
Trusted starting points for delegation chains.

A delegation chain says "A let B act, and B let C act". It is only worth
something if A is someone you trust. So a verifier that is handed a chained
credential needs to know which starting points (trusted roots) you accept.

This module gives three ways to say so, in the order a verifier looks:

1. Pass them in the call: ``vouch.verify(credential, trusted_roots=["yourcompany.com"])``.
2. Set ``VOUCH_TRUSTED_ROOTS`` (comma separated), for services. When it is
   set, it replaces the saved list, even when it is empty.
3. Save them once with ``vouch trust yourcompany.com``. They are kept in
   ``~/.vouch/trusted_roots``, one per line, readable only by you.

A bare domain is short for its did:web identifier: ``yourcompany.com`` means
``did:web:yourcompany.com``. Full DIDs (``did:web:...``, ``did:key:...``,
``did:webvh:...``) work too. A did:webvh root is always the exact DID, SCID
included; a domain never stands for one.
"""

from __future__ import annotations

import logging
import os
import stat
from typing import List, Optional, Tuple

logger = logging.getLogger(__name__)

ENV_VAR = "VOUCH_TRUSTED_ROOTS"
FILE_NAME = "trusted_roots"
# The saved list is a short text file; a larger one is not a list of roots.
_MAX_FILE_BYTES = 64 * 1024


class TrustedRootError(ValueError):
    """A trusted root is not a DID or a domain name."""


def normalize_root(value: str) -> str:
    """The DID a trusted root names.

    A full DID is kept as it is. A bare domain (``yourcompany.com``, or
    ``yourcompany.com:8443`` with a port) becomes its did:web identifier.

    Raises:
      TrustedRootError: ``value`` is neither.
    """
    from . import did_web

    if not isinstance(value, str) or not value or value != value.strip():
        raise TrustedRootError("a trusted root is a DID or a domain name")
    if value.startswith("did:"):
        parts = value.split(":", 2)
        if len(parts) != 3 or not parts[1] or not parts[2]:
            raise TrustedRootError(f"not a DID: {value[:80]!r}")
        if any(ch.isspace() for ch in value):
            raise TrustedRootError(f"not a DID: {value[:80]!r}")
        if value.startswith("did:web:"):
            try:
                did_web.parse_did_web(value)
            except ValueError as e:
                raise TrustedRootError(str(e)) from None
        if value.startswith("did:webvh:"):
            # A did:webvh root is that exact DID: its SCID pins one log, so
            # it is never widened to the domain or to the did:web DID there.
            from . import did_webvh

            try:
                did_webvh.parse_did_webvh(value)
            except did_webvh.DIDWebVHError as e:
                raise TrustedRootError(str(e)) from None
        return value
    try:
        return did_web.create_did_web(value)
    except ValueError:
        raise TrustedRootError(
            f"not a DID or a domain name: {value[:80]!r} (for example yourcompany.com)"
        ) from None


def roots_file() -> str:
    """Where the saved list lives: ``~/.vouch/trusted_roots``."""
    return os.path.join(os.path.expanduser("~"), ".vouch", FILE_NAME)


def _parse_lines(text: str) -> List[str]:
    roots: List[str] = []
    for line in text.splitlines():
        entry = line.strip()
        if not entry or entry.startswith("#"):
            continue
        try:
            root = normalize_root(entry)
        except TrustedRootError:
            logger.warning("Ignoring a line of %s that is not a DID or domain", roots_file())
            continue
        if root not in roots:
            roots.append(root)
    return roots


def _read_saved() -> Tuple[List[str], Optional[str]]:
    """(the saved roots, None), or ([], why the file is not used).

    The file is opened without following a link, then checked on the open
    handle: it must be a regular file owned by this user, not writable by
    others, and at most 64 KiB, since anyone who can write it decides whom
    this account trusts.
    """
    path = roots_file()
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return [], None
    except OSError:
        return [], f"{path} cannot be opened (is it a link?)"
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            return [], f"{path} is not a regular file"
        if os.name == "posix":
            if info.st_uid != os.getuid():
                return [], f"{path} belongs to another user"
            if info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                return [], f"{path} can be changed by other users (run: chmod 600 {path})"
        if info.st_size > _MAX_FILE_BYTES:
            return [], f"{path} is too large"
        with os.fdopen(fd, "rb") as f:
            fd = -1
            data = f.read(_MAX_FILE_BYTES + 1)
    except OSError:
        return [], f"{path} cannot be read"
    finally:
        if fd >= 0:
            os.close(fd)
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return [], f"{path} is not UTF-8 text"
    return _parse_lines(text), None


def saved_roots() -> List[str]:
    """The roots saved with ``vouch trust``, or an empty list.

    A file that is not safe to trust (see :func:`_read_saved`) is ignored,
    with a warning.
    """
    roots, problem = _read_saved()
    if problem is not None:
        logger.warning("%s; no saved trusted roots are used", problem)
    return roots


def _saved_for_change() -> List[str]:
    """The saved roots, for a change: a file that is ignored is never
    overwritten, so earlier roots are not silently lost."""
    roots, problem = _read_saved()
    if problem is not None:
        raise TrustedRootError(f"{problem}; fix or remove it before changing the trusted roots")
    return roots


def env_roots() -> Optional[List[str]]:
    """The roots named by ``VOUCH_TRUSTED_ROOTS``, or None when it is not set."""
    raw = os.environ.get(ENV_VAR)
    if raw is None:
        return None
    return _parse_lines(raw.replace(",", "\n"))


def default_roots() -> Optional[List[str]]:
    """The roots a verifier uses when the caller passes none.

    ``VOUCH_TRUSTED_ROOTS`` when it is set, else the saved list. None when
    neither names any root.
    """
    from_env = env_roots()
    roots = from_env if from_env is not None else saved_roots()
    return roots or None


def _write(roots: List[str]) -> None:
    path = roots_file()
    folder = os.path.dirname(path)
    os.makedirs(folder, mode=0o700, exist_ok=True)
    body = "".join(root + "\n" for root in roots)
    temporary = f"{path}.{os.getpid()}.tmp"
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(body)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def add_root(value: str) -> str:
    """Save a trusted root. Returns the DID saved.

    Raises:
      TrustedRootError: ``value`` is not a DID or domain name, or the saved
        file exists but is not safe to use (it is left as it is).
    """
    root = normalize_root(value)
    roots = _saved_for_change()
    if root not in roots:
        roots.append(root)
        _write(roots)
    return root


def remove_root(value: str) -> bool:
    """Remove a saved trusted root. Returns whether it was saved.

    Raises:
      TrustedRootError: ``value`` is not a DID or domain name.
    """
    root = normalize_root(value)
    roots = _saved_for_change()
    if root not in roots:
        return False
    _write([r for r in roots if r != root])
    return True


__all__ = [
    "ENV_VAR",
    "TrustedRootError",
    "add_root",
    "default_roots",
    "env_roots",
    "normalize_root",
    "remove_root",
    "roots_file",
    "saved_roots",
]
