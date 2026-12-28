"""The command-line tools' personal policy: ``$VOUCH_DIR/policy.json``.

``vouch trust yourcompany.com`` makes it (mode 0600) when no other policy is in
use. ``vouch verify`` and ``vouch agent verify`` read it through the
command-line search order (``--policy``, ``VOUCH_POLICY``,
``./vouch-policy.json``, then this file). Guards and servers never read it.
"""

from __future__ import annotations

import os
from typing import Any, Mapping, Optional

from vouch.exceptions import PolicyError

from vouch.policy._file import cli_policy_path


def signing_policy_path(env: Optional[Mapping[str, str]] = None) -> str:
    """The policy whose pinned keys check a grant before something is signed
    under it: ``VOUCH_POLICY``, else ``$VOUCH_DIR/policy.json``. Never
    ``./vouch-policy.json``, which an opened workspace or a cloned repository
    controls."""
    named = ((os.environ if env is None else env).get("VOUCH_POLICY") or "").strip()
    return named or cli_policy_path(env)


def check_grants_with_pinned_keys(
    signer: Any, env: Optional[Mapping[str, str]] = None
) -> Optional[str]:
    """Let ``signer`` check the grants it signs under with the keys the policy
    pins (``trust.keys``). Returns the problem when that policy is there and
    does not load, else None."""
    path = signing_policy_path(env)
    if not os.path.lexists(path):
        return None
    from vouch.policy import load_policy

    try:
        policy = load_policy(path, env={})
    except PolicyError as e:
        return str(e).splitlines()[0]
    signer._grant_key_resolver = policy.trust.keys.get
    return None


__all__ = [
    "check_grants_with_pinned_keys",
    "signing_policy_path",
]
