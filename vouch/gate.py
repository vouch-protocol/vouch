"""
Server-side credential gate - the production counterpart to ``vouch.protect``.

On the sending side, ``protect`` / ``sign_intent`` make an agent sign every tool
call. On the receiving side, an API has to verify those credentials and reject
unsigned or untrusted callers. That used to be hand-written per endpoint: pull a
header, call ``verify`` with a hard-coded public key, raise 401, and
(if you cared) check the intent matched the route.

``CredentialGate`` collapses that to one object. It is framework-agnostic - the
FastAPI/ASGI adapter in :mod:`vouch.integrations.fastapi` is a thin shell over
it, and the same core backs any other web framework.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, Optional, Union

from vouch.verifier import CredentialPassport, MissingMLDSA44KeyError, Verifier


@dataclass
class GateResult:
    """Outcome of checking one inbound credential."""

    ok: bool
    passport: Optional[CredentialPassport] = None
    reason: Optional[str] = None


class CredentialGate:
    """Verify inbound Vouch credentials and enforce simple intent policy.

    One object, configured once, reused per request::

        gate = CredentialGate(allow_did_resolution=True)
        result = gate.check(incoming_credential)
        if not result.ok:
            reject(401, result.reason)
        agent_did = result.passport.iss

    Key resolution, in order of what you configure:

      * ``public_key=`` - a single trusted issuer key (offline, no network).
      * ``trusted_keys=`` - a ``{did: public_key}`` map of allowed issuers
        (offline; an issuer not in the map is rejected, whatever its DID).
      * otherwise the issuer's key is resolved automatically from ``did:web``
        (set ``allow_did_resolution=False`` to forbid network resolution).

    Optional intent policy - reject a credential whose intent does not match:

      * ``require_action`` / ``require_target`` / ``require_resource`` - exact
        string match against ``passport.intent``.
    """

    def __init__(
        self,
        *,
        public_key: Optional[Union[str, Any]] = None,
        trusted_keys: Optional[Dict[str, str]] = None,
        allow_did_resolution: bool = True,
        require_action: Optional[str] = None,
        require_target: Optional[str] = None,
        require_resource: Optional[str] = None,
        check_status: bool = True,
        trusted_roots: Optional[Any] = None,
        replay_store: Optional[Any] = None,
    ) -> None:
        """
        Args:
          public_key: the one issuer key to accept (offline).
          trusted_keys: ``{did: public_key}``, an offline allowlist: an issuer
            not in the map is refused, even a did:key whose signature
            verifies.
          allow_did_resolution: fetch did:web documents (and status lists)
            when no key is configured. With False nothing is fetched.
          require_action / require_target / require_resource: exact intent
            policy.
          check_status: check credentialStatus (default on). Offline, a
            credential that carries one is refused unless this is False.
          trusted_roots: the trusted starting points of delegation chains
            (else ``trusted_keys``, then VOUCH_TRUSTED_ROOTS or the list saved
            with ``vouch trust``).
          replay_store: this gate remembers every short-lived credential
            (valid 12 hours or less) it accepts until it expires, so the same credential can never be used twice (an
            in-memory store of its own by default). If you run more than one
            server, give them one shared store; False turns it off.
        """
        self._public_key = public_key
        self._allow_did_resolution = allow_did_resolution
        self._require_action = require_action
        self._require_target = require_target
        self._require_resource = require_resource
        self._check_status = check_status
        self._trusted_roots = trusted_roots

        if trusted_keys:
            # An offline allowlist: only these issuers, with these keys.
            self._verifier = Verifier(
                trusted_roots=trusted_keys,
                allow_did_resolution=False,
                check_status=check_status,
                replay_store=replay_store,
                require_trusted_issuer=True,
            )
        else:
            self._verifier = Verifier(
                allow_did_resolution=allow_did_resolution,
                check_status=check_status,
                replay_store=replay_store,
            )

    def check(self, credential: Optional[Union[Dict[str, Any], str]]) -> GateResult:
        """Verify a credential and apply intent policy. Never raises."""
        if not credential:
            return GateResult(ok=False, reason="missing credential")

        try:
            outcome = self._verifier._check(
                credential,
                public_key=self._public_key,
                trusted_roots=self._trusted_roots,
            )
        except MissingMLDSA44KeyError:
            return GateResult(ok=False, reason="no ML-DSA-44 key to check the post-quantum proof")
        except Exception as e:  # defensive: a malformed body must not 500
            return GateResult(ok=False, reason=f"verification error ({type(e).__name__})")

        ok, passport = outcome
        if not ok or passport is None:
            reason = getattr(outcome, "reason", None)
            return GateResult(
                ok=False,
                reason=f"invalid or untrusted credential: {reason}"
                if reason
                else ("invalid or untrusted credential"),
            )

        policy_reason = self._check_policy(passport)
        if policy_reason is not None:
            return GateResult(ok=False, passport=passport, reason=policy_reason)

        return GateResult(ok=True, passport=passport)

    def _check_policy(self, passport: CredentialPassport) -> Optional[str]:
        intent = passport.intent or {}
        for field, expected in (
            ("action", self._require_action),
            ("target", self._require_target),
            ("resource", self._require_resource),
        ):
            if expected is not None and intent.get(field) != expected:
                return f"intent.{field} != {expected!r}"
        return None


__all__ = ["CredentialGate", "GateResult"]
