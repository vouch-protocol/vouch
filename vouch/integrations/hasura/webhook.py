"""
Vouch Protocol Hasura Auth Webhook.

Provides authentication for Hasura GraphQL Engine by verifying AI agent
identity via Vouch-Tokens. Implements Hasura's Auth Webhook specification.

Usage:
    # As standalone server
    from vouch.integrations.hasura import create_webhook_handler
    app = create_webhook_handler()
    app.run(host="0.0.0.0", port=3000)

    # Or integrate with existing Flask/FastAPI app
    from vouch.integrations.hasura import HasuraAuthWebhook
    webhook = HasuraAuthWebhook()
    result = webhook.authenticate(request.headers)
"""

import os
import time
import json
import asyncio
import inspect
import logging
import hashlib
from typing import Dict, Optional, Any, Tuple
from dataclasses import dataclass, field

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from vouch import Verifier

logger = logging.getLogger(__name__)


def _jwk_to_ed25519_public(public_key_jwk: str) -> Ed25519PublicKey:
    """Ed25519PublicKey from a public JWK JSON string (strict Ed25519 checks).

    Raises:
      ValueError: the JWK is not a usable Ed25519 public key.
    """
    from vouch.verifier import _coerce_ed25519_public_key

    key = _coerce_ed25519_public_key(public_key_jwk)
    if key is None:
        raise ValueError("not a usable Ed25519 public JWK")
    return key


class _StoreError:
    """A store call that raised: the request is refused."""

    def __init__(self, error: BaseException, kind: Optional[str] = None) -> None:
        self.kind = kind or type(error).__name__


def _discard(awaitable: Any) -> None:
    """Close a coroutine that is not awaited, so nothing runs and no warning
    is printed."""
    close = getattr(awaitable, "close", None)
    if callable(close):
        close()


@dataclass
class RoleMappingConfig:
    """Configuration for mapping DIDs and reputation to Hasura roles."""

    # Explicit DID → role mapping
    did_roles: Dict[str, str] = field(default_factory=dict)

    # Organization prefix → role mapping (e.g., "acme.com" → "acme_agent")
    org_roles: Dict[str, str] = field(default_factory=dict)

    # Reputation thresholds → roles
    admin_threshold: int = 80
    writer_threshold: int = 50
    reader_threshold: int = 30

    # Default roles
    default_role: str = "agent_minimal"
    delegated_role: str = "agent_delegated"


class HasuraAuthWebhook:
    """
    Hasura Auth Webhook handler for Vouch Protocol.

    Verifies Vouch-Tokens and returns Hasura session variables.

    Example:
        >>> webhook = HasuraAuthWebhook()
        >>> headers = {"Vouch-Token": "eyJ..."}
        >>> result = webhook.authenticate(headers)
        >>> print(result)
        {"X-Hasura-Role": "agent_writer", "X-Hasura-User-Id": "did:web:agent.com"}
    """

    def __init__(
        self,
        trusted_dids: Optional[Dict[str, str]] = None,
        role_config: Optional[RoleMappingConfig] = None,
        allow_did_resolution: bool = True,
        clock_skew_seconds: int = 30,
        nonce_store: Optional[Any] = None,  # Redis client for replay prevention
        revocation_store: Optional[Any] = None,  # Redis client for revocation
        trusted_roots: Optional[Any] = None,
    ):
        """
        Initialize the Hasura Auth Webhook.

        Args:
            trusted_dids: Dict of DID → public key JWK for trusted agents.
                Their keys are used for them, and only they can be given a
                role from their self-reported reputation score.
            role_config: Configuration for role mapping.
            allow_did_resolution: If True, find any other issuer's key from
                its DID (did:key offline, did:web through its DID document).
                With False, only trusted DIDs authenticate.
            clock_skew_seconds: Allowed clock drift for timestamp validation.
            nonce_store: Optional Redis client for replay prevention. Each
                credential is marked with one atomic ``SET ... NX EX``.
            revocation_store: Optional Redis client for key revocation checks.
            trusted_roots: The trusted starting points of delegation chains
                (DIDs or bare domains). When None, the trusted DIDs are used,
                then ``VOUCH_TRUSTED_ROOTS`` or the list saved with
                ``vouch trust``.

        A store that cannot answer refuses the request (fail closed).
        """
        self._trusted_keys: Dict[str, Ed25519PublicKey] = {}
        for did, key in (trusted_dids or {}).items():
            self._trusted_keys[did] = _jwk_to_ed25519_public(key)
        self._allow_resolution = allow_did_resolution
        self._clock_skew = clock_skew_seconds
        self.role_config = role_config or RoleMappingConfig()
        self.nonce_store = nonce_store
        self.revocation_store = revocation_store
        self._trusted_roots = trusted_roots
        from vouch.nonce import MemoryNonceTracker

        # Without a shared nonce store, this webhook remembers the credentials
        # it accepts itself (one server). Give several servers one nonce store.
        self._local_replay_store = MemoryNonceTracker()

        # Load trusted DIDs from environment
        env_trusted = os.getenv("VOUCH_TRUSTED_DIDS")
        if env_trusted:
            try:
                for did, key in json.loads(env_trusted).items():
                    self._trusted_keys[did] = _jwk_to_ed25519_public(key)
            except (json.JSONDecodeError, ValueError):
                logger.warning("Invalid VOUCH_TRUSTED_DIDS JSON")

    def authenticate(self, headers: Dict[str, str]) -> Tuple[bool, Dict[str, Any]]:
        """
        Authenticate a request using Vouch-Token header.

        For an async Redis client (``redis.asyncio``) use
        :meth:`authenticate_async`; here such a client is refused rather than
        read as an answer.

        Args:
            headers: HTTP headers from the request.

        Returns:
            Tuple of (success, session_vars or error).
            On success: (True, {"X-Hasura-Role": ..., "X-Hasura-User-Id": ...})
            On failure: (False, {"error": "..."})
        """
        ok, passport = self._verify_headers(headers)
        if not ok:
            return False, passport

        revoked = self._revocation_lookup(passport)
        if inspect.isawaitable(revoked):
            _discard(revoked)
            return False, {"error": "The revocation store is asynchronous: use authenticate_async"}
        refusal = self._revocation_verdict(revoked)
        if refusal:
            return False, refusal

        first_use = self._replay_mark(passport)
        if inspect.isawaitable(first_use):
            _discard(first_use)
            return False, {"error": "The nonce store is asynchronous: use authenticate_async"}
        refusal = self._replay_verdict(first_use)
        if refusal:
            return False, refusal
        return True, self._accept(passport)

    async def authenticate_async(self, headers: Dict[str, str]) -> Tuple[bool, Dict[str, Any]]:
        """:meth:`authenticate` for async servers and async Redis clients.

        The verification (which may fetch a DID document) runs on a worker
        thread; the stores are awaited when their calls are coroutines.
        """
        ok, passport = await asyncio.to_thread(self._verify_headers, headers)
        if not ok:
            return False, passport
        try:
            revoked = self._revocation_lookup(passport)
            if inspect.isawaitable(revoked):
                revoked = await revoked
        except Exception as e:  # noqa: BLE001 - a store that cannot answer refuses
            revoked = _StoreError(e)
        refusal = self._revocation_verdict(revoked)
        if refusal:
            return False, refusal
        try:
            first_use = self._replay_mark(passport)
            if inspect.isawaitable(first_use):
                first_use = await first_use
        except Exception as e:  # noqa: BLE001
            first_use = _StoreError(e)
        refusal = self._replay_verdict(first_use)
        if refusal:
            return False, refusal
        return True, self._accept(passport)

    # -- the steps ------------------------------------------------------------

    def _verify_headers(self, headers: Dict[str, str]) -> Tuple[bool, Any]:
        """(True, passport) or (False, error dict)."""
        # Extract the credential from headers.
        raw = headers.get("Vouch-Credential") or headers.get("vouch-credential")
        if not raw:
            raw = headers.get("Vouch-Token") or headers.get("vouch-token")
        if not raw:
            auth = headers.get("Authorization") or headers.get("authorization")
            if auth and auth.startswith("Vouch "):
                raw = auth[6:]

        if not raw:
            return False, {"error": "Missing Vouch-Credential header"}

        try:
            credential = json.loads(raw) if isinstance(raw, str) else raw
        except (json.JSONDecodeError, TypeError, RecursionError):
            return False, {"error": "Credential is not valid JSON"}

        if not isinstance(credential, dict):
            return False, {"error": "Credential is not a JSON object"}

        # The key: a trusted DID's own key, else (when allowed) the one its
        # DID names. Nothing is accepted without a checked signature.
        issuer = credential.get("issuer")
        if isinstance(issuer, dict):
            issuer = issuer.get("id")
        issuer = issuer if isinstance(issuer, str) else ""
        public_key = self._trusted_keys.get(issuer)
        if public_key is None and not self._allow_resolution:
            return False, {"error": "Issuer is not a trusted DID"}

        roots = self._trusted_roots
        if roots is None and self._trusted_keys:
            roots = list(self._trusted_keys)
        try:
            valid, passport = Verifier.verify(
                credential,
                public_key=public_key,
                clock_skew_seconds=self._clock_skew,
                allow_did_resolution=self._allow_resolution,
                trusted_roots=roots,
                # With a nonce store (shared by every server) that store
                # decides; otherwise this webhook remembers credentials itself.
                replay_store=False if self.nonce_store else self._local_replay_store,
            )
        except Exception as e:
            logger.warning(f"Credential verification error ({type(e).__name__})")
            return False, {"error": "Credential verification failed"}

        if not valid or not passport:
            return False, {"error": "Invalid credential"}
        return True, passport

    def _revocation_lookup(self, passport) -> Any:
        if not self.revocation_store:
            return None
        try:
            return self.revocation_store.get(f"vouch:revoked:{passport.iss}")
        except Exception as e:  # noqa: BLE001
            return _StoreError(e)

    @staticmethod
    def _revocation_verdict(revoked: Any) -> Optional[Dict[str, str]]:
        # A store that cannot answer refuses: an unknown revocation state is
        # not "not revoked".
        if isinstance(revoked, _StoreError):
            logger.warning(f"Revocation check failed ({revoked.kind}); refusing")
            return {"error": "Revocation status unavailable"}
        if revoked:
            logger.warning("Revoked DID attempted access")
            return {"error": "Agent key has been revoked"}
        return None

    def _replay_mark(self, passport) -> Any:
        """One atomic SET NX EX, keyed by the issuer and the hash of the
        checked proof value; True when this is the first use."""
        if not self.nonce_store:
            return True
        from vouch.verifier import replay_identity, replay_window_too_long

        try:
            if replay_window_too_long(passport.raw_credential):
                return True  # long-lived: meant to be shown again, not remembered
            key, keep_until = replay_identity(passport.raw_credential, self._clock_skew)
            ttl = max(int(keep_until - time.time()) + 1, 1)
            return self.nonce_store.set(f"vouch:nonce:{key}", "1", nx=True, ex=ttl)
        except Exception as e:  # noqa: BLE001
            return _StoreError(e)

    @staticmethod
    def _replay_verdict(first_use: Any) -> Optional[Dict[str, str]]:
        if isinstance(first_use, _StoreError):
            logger.warning(f"Nonce tracking failed ({first_use.kind}); refusing")
            return {"error": "Replay check unavailable"}
        if not first_use:  # SET NX answers nothing (None) when the key exists
            logger.warning("Credential replay refused")
            return {"error": "Token replay detected"}
        return None

    def _accept(self, passport) -> Dict[str, str]:
        session_vars = self._build_session_vars(passport)
        logger.info(f"Authenticated agent: {passport.iss} as {session_vars.get('X-Hasura-Role')}")
        return session_vars

    def _build_session_vars(self, passport) -> Dict[str, str]:
        """Build Hasura session variables from passport."""
        role = self._compute_role(passport)

        # The user is the issuer: the party whose signature was checked.
        session_vars = {
            "X-Hasura-Role": role,
            "X-Hasura-User-Id": passport.iss,
        }

        # Add reputation if available
        if passport.reputation_score is not None:
            session_vars["X-Hasura-Vouch-Reputation"] = str(passport.reputation_score)

        # Add delegation info if present
        if passport.delegation_chain:
            session_vars["X-Hasura-Vouch-Delegation-Depth"] = str(len(passport.delegation_chain))
            # Root issuer is first in chain
            root_issuer = passport.delegation_chain[0].issuer
            session_vars["X-Hasura-Vouch-Root-Issuer"] = root_issuer

        # Add intent hash for audit
        if passport.intent:
            intent_hash = hashlib.sha256(
                json.dumps(passport.intent, sort_keys=True).encode()
            ).hexdigest()[:16]
            session_vars["X-Hasura-Vouch-Intent"] = intent_hash

        return session_vars

    def _compute_role(self, passport) -> str:
        """Compute the Hasura role from verified data only.

        The role follows the issuer, whose signature was checked, never the
        credential's subject field. A reputation score is the issuer's claim
        about itself, so it only grants a role to an issuer in
        ``trusted_dids``; any other issuer gets the default role.
        """
        config = self.role_config
        issuer = passport.iss

        # 1. Check explicit DID mapping
        if issuer in config.did_roles:
            return config.did_roles[issuer]

        # 2. Check organization mapping (the did:web or did:webvh host, label
        # by label). Each prefix keeps its trailing colon.
        if issuer.startswith("did:web:") or issuer.startswith("did:webvh:"):
            from vouch import did_web, did_webvh

            try:
                if issuer.startswith("did:webvh:"):
                    host = did_webvh.parse_did_webvh(issuer).host
                else:
                    host = did_web.parse_did_web(issuer)[0].lower()
            except ValueError:
                host = ""
            for org, role in config.org_roles.items():
                org = org.lower()
                if host == org or host.endswith("." + org):
                    return role

        # 3. Delegated agents get reduced permissions
        if passport.delegation_chain:
            return config.delegated_role

        # 4. Reputation-based assignment, for trusted DIDs only
        if issuer not in self._trusted_keys:
            return config.default_role
        reputation = passport.reputation_score
        if reputation is None:
            reputation = 50

        if reputation >= config.admin_threshold:
            return "agent_admin"
        elif reputation >= config.writer_threshold:
            return "agent_writer"
        elif reputation >= config.reader_threshold:
            return "agent_reader"

        return config.default_role


def create_webhook_handler(
    host: str = "0.0.0.0",
    port: int = 3000,
    **webhook_kwargs,
):
    """
    Create a standalone Flask server for the Hasura Auth Webhook.

    Args:
        host: Host to bind to.
        port: Port to bind to.
        **webhook_kwargs: Arguments passed to HasuraAuthWebhook.

    Returns:
        Flask app instance.

    Example:
        >>> app = create_webhook_handler()
        >>> app.run()  # Runs on http://0.0.0.0:3000
    """
    try:
        from flask import Flask, request, jsonify
    except ImportError:
        raise ImportError("Flask is required for standalone webhook server: pip install flask")

    app = Flask(__name__)
    webhook = HasuraAuthWebhook(**webhook_kwargs)

    @app.route("/auth", methods=["GET"])
    def auth():
        """Hasura Auth Webhook endpoint."""
        headers = dict(request.headers)
        success, result = webhook.authenticate(headers)

        if success:
            return jsonify(result), 200
        else:
            return jsonify(result), 401

    @app.route("/health", methods=["GET"])
    def health():
        """Health check endpoint."""
        return jsonify({"status": "ok", "service": "vouch-hasura-integrator"}), 200

    return app


# CLI entry point
if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Vouch Hasura Auth Webhook")
    parser.add_argument("--host", default="0.0.0.0", help="Host to bind to")
    parser.add_argument("--port", type=int, default=3000, help="Port to bind to")
    parser.add_argument("--debug", action="store_true", help="Enable debug mode")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.debug else logging.INFO,
        format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    )

    app = create_webhook_handler()
    app.run(host=args.host, port=args.port, debug=args.debug)
