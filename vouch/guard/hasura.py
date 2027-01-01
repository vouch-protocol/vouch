"""Hasura adapter: the auth webhook Hasura GraphQL Engine calls per request.

::

    from vouch.guard.hasura import HasuraWebhook

    webhook = HasuraWebhook(resource="https://api.acme.com/v1/graphql")
    ok, session_vars = webhook.authenticate(request.headers)

The credential comes in the ``Vouch-Credential`` header, sent once. It must name the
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
from typing import Any, Dict, Iterable, Mapping, Optional, Tuple, Union

from vouch.exceptions import PolicyError

from vouch.guard._engine import Call, Guard
from vouch.guard._headers import joined_value

logger = logging.getLogger("vouch.guard")

__all__ = ["HasuraWebhook", "RoleMapping", "create_webhook_app", "ACTION"]

#: Request headers: a mapping, or (name, value) pairs, one pair per line.
Headers = Union[Mapping[str, str], Iterable[Tuple[str, str]]]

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
      default_role: the role otherwise (least privilege). A credential's
        ``reputationScore`` is the issuer's own claim, so it never picks a
        role: every role comes from this mapping, which the operator writes.
      delegated_role: the role of any issuer acting through a delegation
        chain (checked before the organisation roles, so an organisation role
        never widens it).
    """

    did_roles: Dict[str, str] = field(default_factory=dict)
    org_roles: Dict[str, str] = field(default_factory=dict)
    org_prefix_roles: Dict[str, str] = field(default_factory=dict)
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
      guard: the guard that decides; by default ``Guard()``, which reads the
        policy file.
      resource: the GraphQL endpoint URL the agents sign for (required).
      roles: the role mapping (default :class:`RoleMapping`).
      header: the request header that carries the credential.
    """

    def __init__(
        self,
        guard: Optional[Guard] = None,
        *,
        resource: str,
        roles: Optional[RoleMapping] = None,
        header: str = "Vouch-Credential",
    ) -> None:
        guard = Guard() if guard is None else guard
        if not isinstance(guard, Guard):
            raise TypeError("HasuraWebhook takes a vouch.guard.Guard")
        guard._needs_target()
        if not isinstance(resource, str) or not resource:
            raise PolicyError(
                "HasuraWebhook needs resource=: the GraphQL endpoint URL agents sign for"
            )
        self.guard = guard
        self.resource = resource
        self.roles = roles or RoleMapping()
        self.header = header.lower()

    # -- entry points --

    def authenticate(self, headers: Headers) -> Tuple[bool, Dict[str, Any]]:
        """Decide one request from its headers (synchronous).

        ``headers`` is a mapping, such as ``request.headers``, or a list of
        (name, value) pairs, one for each header line."""
        decision = self.guard.check(*self._call(headers))
        if not decision.allowed:
            return False, {"error": decision.reason}
        return True, self._session_vars(decision.passport)

    async def authenticate_async(self, headers: Headers) -> Tuple[bool, Dict[str, Any]]:
        """:meth:`authenticate` on the guard's own worker pool, with its
        busy limits."""
        decision = await self.guard.acheck(*self._call(headers))
        if not decision.allowed:
            return False, {"error": decision.reason}
        return True, self._session_vars(decision.passport)

    # -- the parts --

    def _call(self, headers: Headers) -> Tuple[Any, Call]:
        # items() gives every header line, where a name asked for on its own
        # may give the first one only.
        lines = headers.items() if hasattr(headers, "items") else headers
        given = [v for name, v in lines if isinstance(name, str) and name.lower() == self.header]
        return joined_value(given), Call(
            ACTION,
            self.resource,
            transport="hasura",
            log_resource=self.resource,
            # A role for one DID is for that agent alone.
            callers_by_name=tuple(self.roles.did_roles),
        )

    def _session_vars(self, passport: Any) -> Dict[str, str]:
        # The issuer's own reputationScore is not passed on: it is a claim
        # nothing checks, so no permission rule should read it.
        session = {"X-Hasura-Role": self._role(passport), "X-Hasura-User-Id": passport.issuer}
        if passport.delegation_chain:
            session["X-Hasura-Vouch-Delegation-Depth"] = str(len(passport.delegation_chain))
            session["X-Hasura-Vouch-Root-Issuer"] = passport.delegation_chain[0].issuer
        if passport.key_named_by is not None:
            # A row rule on X-Hasura-User-Id can ask for a caller whose keys
            # this server knows itself: this variable is then absent.
            session["X-Hasura-Vouch-Key-Named-By"] = passport.key_named_by
        if passport.intent:
            digest = hashlib.sha256(
                json.dumps(passport.intent, sort_keys=True).encode()
            ).hexdigest()
            session["X-Hasura-Vouch-Intent"] = digest[:16]
        return session

    def _role(self, passport: Any) -> str:
        config = self.roles
        issuer = passport.issuer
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
        return config.default_role


#: The most the webhook app reads of a POST: the client's headers and its query.
_MAX_POST_BYTES = 4 * 1024 * 1024


def create_webhook_app(guard: Optional[Guard] = None, **kwargs: Any) -> Any:
    """A Flask app serving the webhook at ``/auth`` (and ``/health``).

    It takes both of Hasura's webhook modes. With ``GET`` the client's headers
    come as headers. With ``POST`` (``HASURA_GRAPHQL_AUTH_HOOK_MODE=POST``) they
    come in the JSON body, as ``{"headers": {...}}``, so this server's own limit
    on a header does not matter.

    Args:
      guard: the guard; by default ``Guard()``, which reads the policy file.
      **kwargs: passed to :class:`HasuraWebhook` (``resource=`` is required).
    """
    try:
        from flask import Flask, jsonify, request
    except ImportError:
        raise ImportError(
            'the webhook app needs Flask: pip install "vouch-protocol[hasura]"'
        ) from None
    webhook = HasuraWebhook(guard, **kwargs)
    app = Flask(__name__)

    app.config["MAX_CONTENT_LENGTH"] = _MAX_POST_BYTES

    @app.route("/auth", methods=["GET", "POST"])
    def auth() -> Any:
        headers: Any = request.headers
        if request.method == "POST":
            # Hasura's own request: the client's headers are in its body, and
            # nowhere else.
            sent = request.get_json(silent=True)
            headers = sent.get("headers") if isinstance(sent, dict) else None
            if not isinstance(headers, dict):
                headers = {}
        ok, result = webhook.authenticate(headers)
        return jsonify(result), (200 if ok else 401)

    @app.route("/health", methods=["GET"])
    def health() -> Any:
        return jsonify({"status": "ok", "service": "vouch-hasura-webhook"}), 200

    return app
