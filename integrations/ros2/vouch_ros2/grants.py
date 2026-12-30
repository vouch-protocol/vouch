# Copyright 2026 Vouch Protocol Contributors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""
Operator grants for the action gate: the pieces that need no ROS and no gate.

An operator (a fleet owner, a site supervisor) can let a planner drive a robot
without the robot listing that planner. The operator signs a delegation grant
naming the planner as delegatee; the planner signs each action request under
that grant. The gate trusts the operator, and the SDK's grant chain check
proves the request came down a chain that starts at that operator and never
widened on the way.

This module holds the gate-specific parts:

  * the fixed refusal reasons;
  * the physical narrowing rule: a grant may carry ``physicalScope`` and
    ``allowedTasks`` in its intent, and each may only narrow what sits above
    it (the robot's own scope, then each earlier grant);
  * the status list source: synced copies in a directory first (an offline
    robot gets its lists when it docks), then the network if allowed. A list
    that cannot be reached is reported as unreachable, so the gate can fall
    back on short grant lifetimes.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from vouch.profiles.robotics.capability import attenuates, scope_problems
from vouch.status.list import (
    check_credential_status,
    STATUS_NONE,
    STATUS_OK,
    STATUS_REVOKED,
    STATUS_SUSPENDED,
)

# -- fixed refusal reasons ---------------------------------------------------

#: The chain does not start at an operator on the gate's list.
GRANT_OPERATOR_NOT_TRUSTED = 'grant_operator_not_trusted'
#: The chain or one of its links cannot be read.
GRANT_CHAIN_MALFORMED = 'grant_chain_malformed'
#: A grant in the chain is past its validUntil.
GRANT_EXPIRED = 'grant_expired'
#: A grant in the chain is valid for longer than request.max_grant_valid_seconds.
GRANT_LIFETIME_TOO_LONG = 'grant_lifetime_too_long'
#: A grant in the chain names a different robot as its target.
GRANT_NOT_FOR_THIS_ROBOT = 'grant_not_for_this_robot'
#: The SDK's grant chain check refused the chain (signature, binding, non-expansion).
GRANT_CHAIN_INVALID = 'grant_chain_invalid'
#: A grant's physicalScope or allowedTasks cannot be read.
GRANT_SCOPE_MALFORMED = 'grant_scope_malformed'
#: A grant's physicalScope or allowedTasks is broader than what sits above it.
GRANT_WIDENS_SCOPE = 'grant_widens_scope'
#: A grant's status list says it is revoked or suspended.
GRANT_REVOKED = 'grant_revoked'
#: A grant's status list was reached but could not be trusted or read.
GRANT_STATUS_INVALID = 'grant_status_invalid'
#: A grant's status list could not be reached and fail-closed mode is enabled.
GRANT_STATUS_UNREACHABLE = 'grant_status_unreachable'
#: The action is inside the robot's scope but outside a grant's.
OUTSIDE_GRANT = 'outside_grant'

GRANT_REASONS = (
    GRANT_OPERATOR_NOT_TRUSTED,
    GRANT_CHAIN_MALFORMED,
    GRANT_EXPIRED,
    GRANT_LIFETIME_TOO_LONG,
    GRANT_NOT_FOR_THIS_ROBOT,
    GRANT_CHAIN_INVALID,
    GRANT_SCOPE_MALFORMED,
    GRANT_WIDENS_SCOPE,
    GRANT_REVOKED,
    GRANT_STATUS_INVALID,
    GRANT_STATUS_UNREACHABLE,
    OUTSIDE_GRANT,
)

#: The intent fields a grant uses to narrow the planner.
GRANT_SCOPE_FIELD = 'physicalScope'
GRANT_TASKS_FIELD = 'allowedTasks'

#: The longest grant the gate accepts unless configured otherwise: one day.
DEFAULT_MAX_GRANT_SECONDS = 24 * 60 * 60

#: Grant status outcomes recorded in the black box.
STATUS_CHECKED = 'checked'
STATUS_UNREACHABLE = 'unreachable'
STATUS_NOT_LISTED = 'none'


# -- narrowing ----------------------------------------------------------------


def scope_narrowing_problem(parent: Optional[Dict[str, Any]], child: Any) -> Optional[str]:
    """
    Why ``child`` (a grant's physicalScope) is not allowed under ``parent``.

    Returns None when it is fine. ``parent`` is the robot's scope or an
    earlier grant's scope (None means nothing above it limits anything). A
    child that leaves a dimension out does not widen it: the gate checks the
    action against every scope in the chain, so the dimension stays limited
    by whatever above it sets it. A dimension the child does set must be no
    broader than the same dimension above it.
    """
    if not isinstance(child, dict) or scope_problems(child):
        return GRANT_SCOPE_MALFORMED
    if not parent:
        return None
    shared = {key: value for key, value in parent.items() if key in child}
    if shared and not attenuates(shared, child):
        return GRANT_WIDENS_SCOPE
    return None


def tasks_narrowing_problem(parent: Optional[List[str]], child: Any) -> Optional[str]:
    """Why ``child`` (a grant's allowedTasks) is not allowed under ``parent``."""
    if not isinstance(child, list) or not all(isinstance(task, str) for task in child):
        return GRANT_SCOPE_MALFORMED
    if parent is not None and not set(child).issubset(set(parent)):
        return GRANT_WIDENS_SCOPE
    return None


# -- status lists -------------------------------------------------------------


def status_list_filename(url: str) -> str:
    """Return the file name for a synced copy of the status list at ``url``."""
    return hashlib.sha256(url.encode('utf-8')).hexdigest() + '.json'


class StatusListUnreachable(Exception):
    """No copy of the list is on disk and the network did not give one."""


class StatusListSource:
    """
    Where the gate gets status lists: a directory of synced copies, then the network.

    ``directory`` holds lists saved as :func:`status_list_filename` of their
    URL. With ``network`` true, a list not on disk is fetched over HTTPS
    through the SDK's fetcher (which refuses private addresses), with
    ``timeout_seconds`` for the whole fetch. A URL that could not be reached
    is not tried again for ``retry_after_seconds``, so an offline robot does
    not wait on every request.
    """

    def __init__(
        self,
        directory: str = '',
        *,
        network: bool = True,
        timeout_seconds: float = 2.0,
        retry_after_seconds: float = 60.0,
        fetcher: Optional[Callable[[str, float], Dict[str, Any]]] = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.directory = directory
        self.network = network
        self.timeout_seconds = timeout_seconds
        self.retry_after_seconds = retry_after_seconds
        self._fetcher = fetcher
        self._clock = clock
        self._unreachable_until: Dict[str, float] = {}

    def get(self, url: str) -> Dict[str, Any]:
        """Return the status list credential at ``url``. Raises StatusListUnreachable."""
        if self.directory:
            path = os.path.join(self.directory, status_list_filename(url))
            if os.path.isfile(path):
                with open(path, 'r', encoding='utf-8') as handle:
                    return json.load(handle)
        if not self.network:
            raise StatusListUnreachable(url)
        now = self._clock()
        if self._unreachable_until.get(url, 0.0) > now:
            raise StatusListUnreachable(url)
        try:
            return self._fetch(url)
        except Exception as exc:  # noqa: BLE001 - any failure means "not reached"
            self._unreachable_until[url] = now + self.retry_after_seconds
            raise StatusListUnreachable(url) from exc

    def _fetch(self, url: str) -> Dict[str, Any]:
        if self._fetcher is not None:
            return self._fetcher(url, self.timeout_seconds)
        from vouch.net.fetch import default_fetcher

        return default_fetcher().get(url, timeout=self.timeout_seconds)


def check_grant_status(
    grant: Dict[str, Any],
    source: StatusListSource,
    key_for: Callable[[str], Any],
    *,
    clock_skew_seconds: int = 30,
    fail_closed_on_unreachable: bool = False,
    mldsa_key_for: Optional[Callable[[str], Any]] = None,
) -> Tuple[Optional[str], str]:
    """
    Check one grant's credentialStatus, if it has one.

    A status list carries both signatures by default, Ed25519 and ML-DSA.
    ``key_for`` gives the issuer's Ed25519 key and ``mldsa_key_for`` its
    ML-DSA key (a did:key names only the Ed25519 one). A list with an
    ML-DSA signature and no ML-DSA key to check it with is not valid.

    Returns ``(refusal, outcome)``. ``refusal`` is None or one of
    :data:`GRANT_REVOKED` / :data:`GRANT_STATUS_INVALID` /
    :data:`GRANT_STATUS_UNREACHABLE`. ``outcome`` is
    :data:`STATUS_NOT_LISTED`, :data:`STATUS_CHECKED` or
    :data:`STATUS_UNREACHABLE`. By default, an unreachable list does not
    refuse so an offline robot relies on short grant lifetimes instead; set
    ``fail_closed_on_unreachable=True`` to refuse with
    :data:`GRANT_STATUS_UNREACHABLE` when the list cannot be reached.
    """
    if 'credentialStatus' not in grant:
        return None, STATUS_NOT_LISTED
    unreachable: List[str] = []
    # The cryptosuite of each key a list's signatures name, so the right
    # kind of key is handed back for each.
    suites: Dict[str, Set[str]] = {}

    def fetch(url: str) -> Dict[str, Any]:
        try:
            got = source.get(url)
        except StatusListUnreachable:
            unreachable.append(url)
            raise
        proofs = got.get('proof') if isinstance(got, dict) else None
        for proof in proofs if isinstance(proofs, list) else [proofs]:
            if isinstance(proof, dict):
                method, suite = proof.get('verificationMethod'), proof.get('cryptosuite')
                if isinstance(method, str) and isinstance(suite, str):
                    suites.setdefault(method, set()).add(suite)
        return got

    def resolver(issuer: str, verification_method: str) -> Any:
        named = suites.get(verification_method, set())
        if any(suite.startswith('mldsa') for suite in named):
            # One key named for two kinds of signature checks neither.
            if len(named) > 1 or mldsa_key_for is None:
                return None
            return mldsa_key_for(issuer)
        return key_for(issuer)

    result = check_credential_status(
        grant, fetch=fetch, key_resolver=resolver, clock_skew_seconds=clock_skew_seconds
    )
    if result.ok and result.reason in (STATUS_OK, STATUS_NONE):
        return None, STATUS_CHECKED
    if result.reason in (STATUS_REVOKED, STATUS_SUSPENDED):
        return GRANT_REVOKED, STATUS_CHECKED
    if unreachable:
        if fail_closed_on_unreachable:
            return GRANT_STATUS_UNREACHABLE, STATUS_UNREACHABLE
        return None, STATUS_UNREACHABLE
    return GRANT_STATUS_INVALID, STATUS_CHECKED


__all__ = [
    'DEFAULT_MAX_GRANT_SECONDS',
    'GRANT_CHAIN_INVALID',
    'GRANT_CHAIN_MALFORMED',
    'GRANT_EXPIRED',
    'GRANT_LIFETIME_TOO_LONG',
    'GRANT_NOT_FOR_THIS_ROBOT',
    'GRANT_OPERATOR_NOT_TRUSTED',
    'GRANT_REASONS',
    'GRANT_REVOKED',
    'GRANT_SCOPE_FIELD',
    'GRANT_SCOPE_MALFORMED',
    'GRANT_STATUS_INVALID',
    'GRANT_STATUS_UNREACHABLE',
    'GRANT_TASKS_FIELD',
    'GRANT_WIDENS_SCOPE',
    'OUTSIDE_GRANT',
    'STATUS_CHECKED',
    'STATUS_NOT_LISTED',
    'STATUS_UNREACHABLE',
    'StatusListSource',
    'StatusListUnreachable',
    'check_grant_status',
    'scope_narrowing_problem',
    'status_list_filename',
    'tasks_narrowing_problem',
]
