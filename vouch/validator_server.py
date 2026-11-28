"""
Reference validator transport for the Heartbeat Protocol (Specification §11.3).

A single-region HTTP server that puts the existing continuous-trust runtime
(HeartbeatValidator, HeartbeatQuorum) on the wire so an agent can renew trust,
read its session status, fetch its published SessionVoucher, and so an authority
can revoke a DID. It is a clean reference, not production infrastructure: storage
is the existing pluggable in-memory store, and there is no Raft, no multi-region,
no multi-tenancy, and no hosting. Those belong to the commercial layer.

Endpoints:
  POST /heartbeat                     submit a signed heartbeat, get a signed voucher
  GET  /sessions/{did}/{session_id}   session status
  GET  /vouchers/{did}/{session_id}   the last issued voucher (cache-friendly)
  POST /revoke                        revoke a DID (requires the configured credential)
  GET  /healthz                       liveness

The coordinator is either a HeartbeatValidator (single validator) or a
HeartbeatQuorum (M-of-N). Both expose validate(request); this server normalizes
their result shapes and signs the issued voucher with the server's own key.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import threading
from typing import Any, Awaitable, Callable, Dict, Optional, Tuple, Union

from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse

from . import data_integrity
from .heartbeat import HeartbeatValidator
from .quorum import HeartbeatQuorum
from .revocation import MemoryRevocationStore, RevocationRegistry

Coordinator = Union[HeartbeatValidator, HeartbeatQuorum]


class VoucherStore:
    """In-memory cache of the last issued voucher per (subject_did, session_id)."""

    def __init__(self) -> None:
        self._data: Dict[Tuple[str, str], Dict[str, Any]] = {}
        self._lock = threading.Lock()

    def put(self, did: str, session_id: str, voucher: Dict[str, Any]) -> None:
        with self._lock:
            self._data[(did, session_id)] = voucher

    def get(self, did: str, session_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            return self._data.get((did, session_id))


def _etag(payload: Dict[str, Any]) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return '"' + hashlib.sha256(raw).hexdigest()[:32] + '"'


def _normalize(result: Any) -> Dict[str, Any]:
    """Flatten a HeartbeatValidationResult or QuorumResult into a dict."""
    out: Dict[str, Any] = {"ok": bool(result.ok), "session_voucher": result.session_voucher}
    # Single-validator result carries reasons; quorum result carries the tally.
    if hasattr(result, "reasons"):
        out["reasons"] = list(result.reasons)
    if hasattr(result, "rejections"):
        out["rejections"] = dict(result.rejections)
        out["threshold"] = result.threshold
        out["votes_for"] = result.votes_for
        out["approving_dids"] = list(result.approving_dids)
    return out


def create_validator_app(
    coordinator: Coordinator,
    signer: Any,
    revocation: Optional[RevocationRegistry] = None,
    voucher_store: Optional[VoucherStore] = None,
    revoke_token: Optional[str] = None,
    revoke_authorizer: Optional[Callable[[Request], Awaitable[bool]]] = None,
) -> FastAPI:
    """
    Build the validator FastAPI app.

    Args:
      coordinator: a HeartbeatValidator or HeartbeatQuorum.
      signer: a vouch.Signer used to sign issued vouchers.
      revocation: a RevocationRegistry. Defaults to a local-only memory registry
        (no remote .well-known lookups) so the reference server is self-contained.
      voucher_store: where issued vouchers are cached for GET /vouchers.
      revoke_token: a shared secret; POST /revoke then requires
        `Authorization: Bearer <revoke_token>`.
      revoke_authorizer: an async callable deciding whether a /revoke request is
        authorized (for example, checking a signed request or mTLS identity).
        When both are given, both must allow.

    With neither configured, POST /revoke is disabled and answers 403.
    """
    if revocation is None:
        revocation = RevocationRegistry(local_store=MemoryRevocationStore(), check_remote=False)
    if voucher_store is None:
        voucher_store = VoucherStore()

    if signer is None or getattr(signer, "_raw_priv", None) is None:
        raise ValueError("validator server requires a Signer with an Ed25519 key")

    app = FastAPI(title="Vouch Validator", version="1")

    def _sign_voucher(voucher: Dict[str, Any]) -> Dict[str, Any]:
        signed = dict(voucher)
        signed["proof"] = data_integrity.build_proof(
            signed, signer._raw_priv, signer.verification_method_id()
        )
        return signed

    @app.get("/healthz")
    async def healthz() -> Dict[str, Any]:
        return {"ok": True, "validator": signer.get_did()}

    @app.post("/heartbeat")
    async def heartbeat(request: Request) -> JSONResponse:
        try:
            body = await request.json()
        except Exception:
            return JSONResponse({"ok": False, "reasons": ["body_not_json"]}, status_code=400)
        if not isinstance(body, dict):
            return JSONResponse({"ok": False, "reasons": ["body_not_object"]}, status_code=400)

        did = body.get("subject_did")
        session_id = body.get("session_id")
        if not did or not session_id:
            return JSONResponse(
                {"ok": False, "reasons": ["missing_subject_did_or_session_id"]},
                status_code=400,
            )

        if await revocation.is_revoked(did):
            return JSONResponse({"ok": False, "revoked": True}, status_code=403)

        result = _normalize(coordinator.validate(body))
        if not result["ok"]:
            # A rejected heartbeat is a valid, expected outcome, not a server error.
            return JSONResponse(result, status_code=200)

        voucher = _sign_voucher(result["session_voucher"])
        voucher_store.put(did, session_id, voucher)
        result["session_voucher"] = voucher
        return JSONResponse(result, status_code=200)

    @app.get("/sessions/{did}/{session_id}")
    async def session_status(did: str, session_id: str) -> Dict[str, Any]:
        voucher = voucher_store.get(did, session_id)
        return {
            "subject_did": did,
            "session_id": session_id,
            "has_active_voucher": voucher is not None,
            "revoked": await revocation.is_revoked(did),
        }

    @app.get("/vouchers/{did}/{session_id}")
    async def get_voucher(did: str, session_id: str, request: Request) -> Response:
        voucher = voucher_store.get(did, session_id)
        if voucher is None:
            return JSONResponse({"error": "no_voucher_for_session"}, status_code=404)
        etag = _etag(voucher)
        if request.headers.get("if-none-match") == etag:
            return Response(status_code=304, headers={"ETag": etag})
        return JSONResponse(
            voucher,
            headers={
                "ETag": etag,
                # The voucher is short-lived; let caches hold it briefly but
                # revalidate against the ETag.
                "Cache-Control": "public, max-age=30, must-revalidate",
            },
        )

    async def _revoke_allowed(request: Request) -> Tuple[bool, int, str]:
        if revoke_token is None and revoke_authorizer is None:
            return False, 403, "revocation_not_enabled"
        if revoke_token is not None:
            header = request.headers.get("authorization", "")
            scheme, _, presented = header.partition(" ")
            if scheme.lower() != "bearer" or not hmac.compare_digest(
                presented.encode("utf-8"), revoke_token.encode("utf-8")
            ):
                return False, 401, "unauthorized"
        if revoke_authorizer is not None and not await revoke_authorizer(request):
            return False, 401, "unauthorized"
        return True, 200, ""

    @app.post("/revoke")
    async def revoke(request: Request) -> JSONResponse:
        allowed, status, error = await _revoke_allowed(request)
        if not allowed:
            return JSONResponse({"error": error}, status_code=status)
        try:
            body = await request.json()
        except Exception:
            return JSONResponse({"error": "body_not_json"}, status_code=400)
        did = (body or {}).get("did")
        if not did:
            return JSONResponse({"error": "missing_did"}, status_code=400)
        record = await revocation.revoke(
            did=did,
            reason=(body.get("reason") or "unspecified"),
            revoked_by=body.get("revoked_by"),
        )
        return JSONResponse(
            {"revoked": True, "did": did, "revoked_at": record.revoked_at}, status_code=200
        )

    # Expose the wiring for tests and embedding.
    app.state.coordinator = coordinator
    app.state.revocation = revocation
    app.state.voucher_store = voucher_store
    return app


# ---------------------------------------------------------------------------
# `vouch validator`: run one validator as a service
# ---------------------------------------------------------------------------

DEFAULT_VALIDATOR_PORT = 8088
VALIDATOR_HOST_ENV = "VOUCH_VALIDATOR_HOST"
VALIDATOR_AGENTS_ENV = "VOUCH_VALIDATOR_AGENTS"
VALIDATOR_REVOKE_TOKEN_ENV = "VOUCH_VALIDATOR_REVOKE_TOKEN"
# How long a did:web agent's resolved key is reused before it is fetched again.
_KEY_CACHE_SECONDS = 300.0


def add_arguments(parser: Any) -> None:
    """The flags of `vouch validator`."""
    import os

    env = os.environ
    parser.add_argument(
        "--did",
        help="The validator's own DID, from the keystore. Optional when the keystore holds "
        "exactly one identity",
    )
    parser.add_argument("--key", help="Path to the validator's key file, in place of the keystore")
    parser.add_argument(
        "--dev", action="store_true", help="Use a random validator key for this run only"
    )
    parser.add_argument(
        "--create-identity",
        dest="create_identity",
        action="store_true",
        help="When the keystore holds no identity, make a did:key identity there and keep it",
    )
    parser.add_argument(
        "--host",
        default=env.get(VALIDATOR_HOST_ENV, "127.0.0.1"),
        help="Address to listen on. Agents on other machines need 0.0.0.0",
    )
    parser.add_argument("--port", type=int, default=DEFAULT_VALIDATOR_PORT, help="HTTP port")
    parser.add_argument(
        "--agent",
        dest="agents",
        action="append",
        default=[a for a in env.get(VALIDATOR_AGENTS_ENV, "").replace(",", " ").split() if a],
        help="DID of an agent whose heartbeats this validator accepts (repeat for several). "
        "Without any, only did:key agents are accepted",
    )
    parser.add_argument(
        "--interval",
        default="60s",
        help="How often the agent sends a heartbeat, for example 60s",
    )
    parser.add_argument(
        "--max-missed",
        dest="max_missed",
        type=int,
        default=2,
        help="Heartbeats that may be missed before the session lapses",
    )
    parser.add_argument(
        "--voucher-validity",
        dest="voucher_validity",
        default="2m",
        help="How long each issued SessionVoucher lasts, a little longer than the interval",
    )


class ValidatorSetupError(ValueError):
    """The validator settings cannot work."""


def _agent_key_resolver(agents: Any) -> Callable[[str], Optional[str]]:
    """Find an accepted agent's public key: did:key offline, did:web from its
    DID document over HTTPS (public addresses only), cached for a few minutes.
    DIDs that are not accepted are never looked up."""
    import time

    from .did_web import resolve_did_web_sync

    accepted = set(agents)
    cache: Dict[str, Tuple[float, Optional[str]]] = {}
    lock = threading.Lock()

    def resolve(did: str) -> Optional[str]:
        if did not in accepted or not did.startswith("did:web:"):
            return None
        with lock:
            hit = cache.get(did)
            if hit is not None and time.monotonic() - hit[0] < _KEY_CACHE_SECONDS:
                return hit[1]
        key: Optional[str] = None
        try:
            document = resolve_did_web_sync(did)
        except Exception:  # noqa: BLE001 - an unreachable DID has no key
            document = None
        if document is not None and document.id == did:
            for method in document.verification_methods:
                if method.id in (did + "#key-1", "#key-1"):
                    if method.public_key_multibase:
                        key = method.public_key_multibase
                    elif method.public_key_jwk:
                        key = json.dumps(method.public_key_jwk)
                    break
        with lock:
            cache[did] = (time.monotonic(), key)
        return key

    return resolve


class _AcceptedAgents(HeartbeatValidator):
    """A HeartbeatValidator that only takes heartbeats from the accepted agents."""

    accepted: Tuple[str, ...] = ()

    def validate(self, request: Dict[str, Any]) -> Any:
        from .heartbeat import HeartbeatValidationResult

        subject = request.get("subject_did") if isinstance(request, dict) else None
        if self.accepted:
            if subject not in self.accepted:
                return HeartbeatValidationResult(ok=False, reasons=["agent_not_accepted"])
        elif not (isinstance(subject, str) and subject.startswith("did:key:")):
            return HeartbeatValidationResult(ok=False, reasons=["agent_not_accepted"])
        return super().validate(request)


def _validator_identity(args: Any) -> Tuple[str, str]:
    """The validator's own DID and private JWK."""
    from .keys import KeyManager, generate_identity
    from .multikey import encode_ed25519_public
    from .sidecar import SidecarError, resolve_identity

    if args.create_identity and not (args.key or args.dev or args.did):
        km = KeyManager()
        if not km.list_identities():
            identity = generate_identity()
            x = json.loads(identity.public_key_jwk)["x"]
            raw = base64.urlsafe_b64decode(x + "=" * (-len(x) % 4))
            identity.did = "did:key:" + encode_ed25519_public(raw)
            km.create_identity(identity)
    try:
        resolved = resolve_identity(
            did=args.did, key_path=args.key, dev=args.dev, ask_passphrase=None
        )
    except SidecarError as e:
        raise ValidatorSetupError(str(e)) from None
    return resolved.did, resolved.private_jwk


def build_validator(args: Any) -> Tuple[FastAPI, str]:
    """Turn `vouch validator` flags into the app and the validator's DID.

    Raises:
      ValidatorSetupError: the settings cannot work.
    """
    import os

    from .sidecar import SidecarError, parse_duration
    from .signer import Signer

    for agent in args.agents:
        if not agent.startswith(("did:key:", "did:web:")):
            raise ValidatorSetupError(f"--agent {agent}: only did:key and did:web agents")
    try:
        interval = parse_duration(args.interval)
        voucher_seconds = parse_duration(args.voucher_validity)
    except SidecarError as e:
        raise ValidatorSetupError(str(e)) from None
    if interval < 1 or voucher_seconds < 1:
        raise ValidatorSetupError("--interval and --voucher-validity must be at least 1 second")
    if args.max_missed < 0:
        raise ValidatorSetupError("--max-missed cannot be negative")

    did, private_jwk = _validator_identity(args)
    signer = Signer(private_key=private_jwk, did=did)
    validator = _AcceptedAgents(
        validator_did=did,
        key_resolver=_agent_key_resolver(args.agents),
        interval_seconds=float(interval),
        max_missed_intervals=args.max_missed,
        voucher_valid_seconds=voucher_seconds,
    )
    validator.accepted = tuple(args.agents)
    token = os.environ.pop(VALIDATOR_REVOKE_TOKEN_ENV, "") or None
    for name in ("VOUCH_ED25519_SEED", "VOUCH_PRIVATE_KEY", "VOUCH_KEY_PASSPHRASE"):
        os.environ.pop(name, None)
    return create_validator_app(coordinator=validator, signer=signer, revoke_token=token), did


def run(args: Any) -> int:
    """Start `vouch validator` and serve until interrupted. Returns an exit code."""
    import sys

    try:
        import uvicorn
    except ImportError:
        print(
            "vouch validator needs the server packages: pip install \"vouch-protocol[server]\"",
            file=sys.stderr,
        )
        return 1
    try:
        app, did = build_validator(args)
    except (ValidatorSetupError, ValueError, OSError) as e:
        print(f"vouch validator: {e}", file=sys.stderr)
        return 1
    accepted = ", ".join(args.agents) or "did:key agents"
    print(
        json.dumps(
            {
                "msg": "validator listening",
                "address": f"{args.host}:{args.port}",
                "validator": did,
                "accepts": accepted,
            }
        ),
        flush=True,
    )
    uvicorn.run(app, host=args.host, port=args.port, log_level="warning")
    return 0
