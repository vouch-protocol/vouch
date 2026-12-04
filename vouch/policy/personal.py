"""The command-line tools' personal policy: ``$VOUCH_DIR/policy.json``.

``vouch trust acme.com`` adds ``did:web:acme.com`` to ``trust.roots`` in this
file, creating it (mode 0600) when it is missing, and ``vouch untrust``
removes it. ``vouch verify`` and ``vouch agent verify`` read it through the
command-line search order (``--policy``, ``VOUCH_POLICY``,
``./vouch-policy.json``, then this file). Guards and servers never read it.
"""

from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Mapping, Optional

from vouch.exceptions import PolicyError

from vouch.policy import Policy
from vouch.policy._file import cli_policy_path, parse_policy_text, read_policy_bytes


def _read_document(path: str) -> Dict[str, Any]:
    if not os.path.lexists(path):
        return {"version": 1}
    document, problems = parse_policy_text(read_policy_bytes(path), path)
    # Load it once, so a change is never written on top of a broken file.
    Policy.from_dict(document, source=path, env={}, _problems=problems)
    return document


def _write_document(path: str, document: Dict[str, Any]) -> None:
    Policy.from_dict(document, source=path, env={})
    folder = os.path.dirname(path)
    os.makedirs(folder, mode=0o700, exist_ok=True)
    body = json.dumps(document, indent=2) + "\n"
    temporary = f"{path}.{os.getpid()}.tmp"
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(body)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def personal_roots(env: Optional[Mapping[str, str]] = None) -> List[str]:
    """The roots in ``$VOUCH_DIR/policy.json``, or an empty list.

    Raises:
      PolicyError: the file exists but does not load.
    """
    path = cli_policy_path(env)
    if not os.path.lexists(path):
        return []
    from vouch.policy import load_policy

    return list(load_policy(path, env={}).trust.roots)


def add_personal_root(value: str, env: Optional[Mapping[str, str]] = None) -> str:
    """Add a trusted root to ``$VOUCH_DIR/policy.json``. Returns the DID.

    Raises:
      PolicyError: ``value`` is not a DID or domain name, or the file does
        not load (it is left as it is).
    """
    from vouch.trusted_roots import TrustedRootError, normalize_root

    try:
        root = normalize_root(value)
    except TrustedRootError as e:
        raise PolicyError(str(e)) from None
    path = cli_policy_path(env)
    document = _read_document(path)
    trust = document.setdefault("trust", {})
    if not isinstance(trust, dict):
        raise PolicyError(f"{path}: /trust: must be an object")
    roots = trust.setdefault("roots", [])
    normalised = [normalize_root(r) if isinstance(r, str) else r for r in roots]
    if root not in normalised:
        roots.append(root)
        _write_document(path, document)
    return root


def remove_personal_root(value: str, env: Optional[Mapping[str, str]] = None) -> bool:
    """Remove a trusted root from ``$VOUCH_DIR/policy.json``. Returns
    whether it was there.

    Raises:
      PolicyError: ``value`` is not a DID or domain name, or the file does
        not load.
    """
    from vouch.trusted_roots import TrustedRootError, normalize_root

    try:
        root = normalize_root(value)
    except TrustedRootError as e:
        raise PolicyError(str(e)) from None
    path = cli_policy_path(env)
    if not os.path.lexists(path):
        return False
    document = _read_document(path)
    trust = document.get("trust")
    roots = trust.get("roots") if isinstance(trust, dict) else None
    if not isinstance(roots, list):
        return False
    kept = [r for r in roots if not (isinstance(r, str) and normalize_root(r) == root)]
    if len(kept) == len(roots):
        return False
    trust["roots"] = kept
    if not kept and trust.get("acceptDelegates") is True:
        del trust["acceptDelegates"]
    _write_document(path, document)
    return True


__all__ = ["add_personal_root", "personal_roots", "remove_personal_root"]
