"""Hasura adapter: the auth webhook Hasura GraphQL Engine calls per request.

::

    from vouch.guard import Guard, load_policy
    from vouch.guard.hasura import HasuraWebhook

    webhook = HasuraWebhook(Guard(load_policy()), resource="https://api.acme.com/v1/graphql")
    ok, session_vars = webhook.authenticate(request.headers)

The credential comes in the ``Vouch-Credential`` header. It must name the
action ``hasura.request`` and the configured ``resource`` (the GraphQL
endpoint URL the agents sign for). The engine decides; this adapter then maps
the verified issuer to a Hasura role (:class:`RoleMapping`). To refuse a
revoked DID anywhere in the chain, give the guard a DID revocation registry
(``Guard(policy, revocation_registry=...)``): it is asked before the
credential is marked used, so a registry outage never uses a credential up.

Success returns ``(True, session variables)``, a refusal ``(False,
{"error": <reason>})``.
"""

from __future__ import annotations

import hashlib
import json
import logging
from dataclasses import dataclass, field
from typing import Any, Dict, Mapping, Optional, Tuple

from vouch.exceptions import PolicyError

from vouch.guard._engine import Call, Guard

logger = logging.getLogger("vouch.guard")

__all__ = ["HasuraWebhook", "RoleMapping", "create_webhook_app", "ACTION"]

#: The action every credential for the webhook names.
ACTION = "hasura.request"


@dataclass
class RoleMapping:
    """How a verified issuer maps to a Hasura role.

    Attributes:
      did_roles: an exact DID to a role.
      org_roles: an organisation DID (a bare domain means its did:web) to a
        role. Exact DIDs only, never a subdomain or path.
      org_prefix_roles: a DID prefix the operator writes (whole labels: a
        missing trailing ":" is added) to a role.
      admin_threshold, writer_threshold, reader_threshold: reputation bands.
        A reputation score is the issuer's own claim, so it only gives a role
        to an issuer listed in ``trust.issuers`` or ``trust.keys``.
      default_role: the role otherwise.
      delegated_role: the role of any issuer acting through a delegation
        chain (checked before the organisation roles, so an organisation role
        never widens it).
    """

    did_roles: Dict[str, str] = field(default_factory=dict)
    org_roles: Dict[str, str] = field(default_factory=dict)
    org_prefix_roles: Dict[str, str] = field(default_factory=dict)
    admin_threshold: int = 80
    writer_threshold: int = 50
    reader_threshold: int = 30
    default_role: str = "agent_minimal"
    delegated_role: str = "agent_delegated"


def _org_did(org: str) -> Optional[str]:
    from vouch.trusted_roots import TrustedRootError, normalize_root

    try:
        return normalize_root(org)
    except TrustedRootError:
        return None


class HasuraWebhook:
    """The Hasura auth webhook over one :class:`Guard`.

    Args:
      guard: the guard that decides.
      resource: the GraphQL endpoint URL the agents sign for (required).
      roles: the role mapping (default :class:`RoleMapping`).
      header: the request header that carries the credential.
    """

    def __init__(
        self,
        guard: Guard,
        *,
        resource: str,
        roles: Optional[RoleMapping] = None,
        header: str = "Vouch-Credential",
    ) -> None:
        if not isinstance(guard, Guard):
            raise TypeError("HasuraWebhook takes a vouch.guard.Guard")
        if not isinstance(resource, str) or not resource:
            raise PolicyError(
                "HasuraWebhook needs resource=: the GraphQL endpoint URL agents sign for"
            )
        self.guard = guard
        self.resource = resource
        self.roles = roles or RoleMapping()
        self.header = header.lower()

    # -- entry points --

    def authenticate(self, headers: Mapping[str, str]) -> Tuple[bool, Dict[str, Any]]:
        """Decide one request from its headers (synchronous)."""
        decision = self.guard.check(*self._call(headers))
        if not decision.allowed:
            return False, {"error": decision.reason}
        return True, self._session_vars(decision.passport)

    async def authenticate_async(self, headers: Mapping[str, str]) -> Tuple[bool, Dict[str, Any]]:
        """:meth:`authenticate` on the guard's own worker pool, with its
        busy limits."""
        decision = await self.guard.acheck(*self._call(headers))
        if not decision.allowed:
            return False, {"error": decision.reason}
        return True, self._session_vars(decision.passport)

    # -- the parts --

    def _call(self, headers: Mapping[str, str]) -> Tuple[Any, Call]:
        credential = None
        for name, value in dict(headers).items():
            if isinstance(name, str) and name.lower() == self.header:
                credential = value
                break
        return credential, Call(
            ACTION, self.resource, transport="hasura", log_resource=self.resource
        )

    def _session_vars(self, passport: Any) -> Dict[str, str]:
        session = {"X-Hasura-Role": self._role(passport), "X-Hasura-User-Id": passport.iss}
        if passport.reputation_score is not None:
            session["X-Hasura-Vouch-Reputation"] = str(passport.reputation_score)
        if passport.delegation_chain:
            session["X-Hasura-Vouch-Delegation-Depth"] = str(len(passport.delegation_chain))
            session["X-Hasura-Vouch-Root-Issuer"] = passport.delegation_chain[0].issuer
        if passport.intent:
            digest = hashlib.sha256(
                json.dumps(passport.intent, sort_keys=True).encode()
            ).hexdigest()
            session["X-Hasura-Vouch-Intent"] = digest[:16]
        return session

    def _role(self, passport: Any) -> str:
        config = self.roles
        issuer = passport.iss
        if issuer in config.did_roles:
            return config.did_roles[issuer]
        if passport.delegation_chain:
            return config.delegated_role
        for org, role in config.org_roles.items():
            if _org_did(org) == issuer:
                return role
        for prefix, role in config.org_prefix_roles.items():
            prefix = prefix if prefix.endswith(":") else prefix + ":"
            if prefix.startswith("did:") and issuer.startswith(prefix):
                return role
        trust = self.guard.policy.trust
        if issuer not in trust.issuers and issuer not in trust.keys:
            return config.default_role
        reputation = passport.reputation_score
        if reputation is None:
            reputation = 50
        if reputation >= config.admin_threshold:
            return "agent_admin"
        if reputation >= config.writer_threshold:
            return "agent_writer"
        if reputation >= config.reader_threshold:
            return "agent_reader"
        return config.default_role


def create_webhook_app(guard: Optional[Guard] = None, **kwargs: Any) -> Any:
    """A Flask app serving the webhook at ``GET /auth`` (and ``/health``).

    Args:
      guard: the guard; by default ``Guard(load_policy())``.
      **kwargs: passed to :class:`HasuraWebhook` (``resource=`` is required).
    """
    try:
        from flask import Flask, jsonify, request
    except ImportError:
        raise ImportError(
            'the webhook app needs Flask: pip install "vouch-protocol[hasura]"'
        ) from None
    if guard is None:
        from vouch.policy import load_policy

        guard = Guard(load_policy())
    webhook = HasuraWebhook(guard, **kwargs)
    app = Flask(__name__)

    @app.route("/auth", methods=["GET"])
    def auth() -> Any:
        ok, result = webhook.authenticate(dict(request.headers))
        return jsonify(result), (200 if ok else 401)

    @app.route("/health", methods=["GET"])
    def health() -> Any:
        return jsonify({"status": "ok", "service": "vouch-hasura-webhook"}), 200

    return app
