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
  GET  /vouchers/{did}/{session_id}   the last issued voucher while it is current
  POST /revoke                        revoke a DID (requires the configured credential)
  GET  /healthz                       liveness

The coordinator is either a HeartbeatValidator (single validator) or a
HeartbeatQuorum (M-of-N). Both expose validate(request); this server normalizes
their result shapes and signs the issued voucher with the server's own key.
Validation runs on a worker thread, so a slow check never holds up the other
requests.
"""

from __future__ import annotations

import base64
import contextlib
import glob
import hashlib
import hmac
import json
import logging
import os
import re
import threading
import time
import urllib.parse
from collections import OrderedDict
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable, Dict, Iterator, List, Optional, Set, Tuple, Union

from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

from . import data_integrity
from .heartbeat import (
    HeartbeatStoreInterface,
    HeartbeatValidationResult,
    HeartbeatValidator,
    _parse_iso,
)
from .quorum import HeartbeatQuorum
from .revocation import MemoryRevocationStore, RevocationRegistry, RevocationUnavailable

logger = logging.getLogger("vouch.validator")

Coordinator = Union[HeartbeatValidator, HeartbeatQuorum]

# A heartbeat is under 1 KiB plus about 47 bytes for each action leaf hash, so
# a body of 1 MiB holds the largest number of leaf hashes accepted with room
# to spare. Anything larger is refused before it is read in full.
MAX_HEARTBEAT_BYTES = 1024 * 1024
MAX_ACTION_LEAF_HASHES = 10_000
MAX_REVOKE_BYTES = 16 * 1024
# Values kept for every session are bounded, so the session cap bounds memory.
MAX_DID_LENGTH = 1024
MAX_SESSION_ID_LENGTH = 256
# A canary commitment or reveal is 44 characters ("u" and 32 bytes, base64url).
MAX_CANARY_LENGTH = 128


def _refuse_constant(name: str) -> Any:
    raise ValueError(f"{name} is not allowed in JSON")


def _parse_json(raw: bytes) -> Any:
    return json.loads(raw, parse_constant=_refuse_constant)


def _valid_until(voucher: Dict[str, Any]) -> float:
    """The voucher's validUntil as a POSIX time. A voucher without a readable
    one counts as already expired, so it is never served."""
    try:
        return _parse_iso(voucher["validUntil"]).timestamp()
    except (KeyError, TypeError, ValueError):
        return float("-inf")


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class VoucherStore:
    """In-memory cache of the last issued voucher per (subject_did, session_id).

    A voucher is served only until its validUntil passes. Expired vouchers are
    dropped as new ones come in, so the cache does not grow without bound.
    """

    def __init__(self) -> None:
        self._data: "OrderedDict[Tuple[str, str], Tuple[float, Dict[str, Any]]]" = OrderedDict()
        self._lock = threading.Lock()

    def put(
        self,
        did: str,
        session_id: str,
        voucher: Dict[str, Any],
        now: Optional[datetime] = None,
    ) -> None:
        moment = (now or _utc_now()).timestamp()
        key = (did, session_id)
        with self._lock:
            # Vouchers are added in time order and share one validity window,
            # so the expired ones are at the front.
            while self._data:
                first = next(iter(self._data))
                if self._data[first][0] > moment:
                    break
                del self._data[first]
            self._data[key] = (_valid_until(voucher), voucher)
            self._data.move_to_end(key)

    def get(
        self, did: str, session_id: str, now: Optional[datetime] = None
    ) -> Optional[Dict[str, Any]]:
        """The voucher, or None when there is none or it has expired."""
        moment = (now or _utc_now()).timestamp()
        key = (did, session_id)
        with self._lock:
            entry = self._data.get(key)
            if entry is None:
                return None
            if entry[0] <= moment:
                del self._data[key]
                return None
            return entry[1]

    def delete(self, did: str, session_id: str) -> None:
        with self._lock:
            self._data.pop((did, session_id), None)

    def __len__(self) -> int:
        with self._lock:
            return len(self._data)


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


def _coordinator_now(coordinator: Any) -> datetime:
    """The coordinator's clock (injectable in tests), or the system clock."""
    validators = getattr(coordinator, "validators", None)
    source = validators[0].validator if validators else coordinator
    clock = getattr(source, "clock", None)
    now = clock() if callable(clock) else _utc_now()
    return now.astimezone(timezone.utc)


def _session_lapsed(coordinator: Any, did: str, session_id: str) -> bool:
    """True when the session has lapsed: for a quorum, when the validators
    that still hold it live can no longer reach the threshold."""

    def lapsed(validator: Any) -> bool:
        try:
            state = validator.store.get(validator._session_key(did, session_id))
        except AttributeError:
            return False
        return bool(state and state.get("lapsed"))

    if isinstance(coordinator, HeartbeatQuorum):
        live = sum(qv.weight for qv in coordinator.validators if not lapsed(qv.validator))
        return live < coordinator.threshold
    return lapsed(coordinator)


async def _read_limited(request: Request, limit: int) -> Tuple[bytes, int]:
    """Read the request body, but never more than `limit` bytes.

    Returns the body and 0, or empty bytes and the HTTP status to answer with:
    413 when the body is too large, 400 when its Content-Length is not a number.
    """
    declared = request.headers.get("content-length")
    if declared is not None:
        if not declared.strip().isdigit():
            return b"", 400
        if int(declared) > limit:
            return b"", 413
    body = bytearray()
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body) > limit:
            return b"", 413
    return bytes(body), 0


def _refused(reason: str, status: int = 400) -> JSONResponse:
    return JSONResponse({"ok": False, "reasons": [reason]}, status_code=status)


# HTTP headers carry the token as Latin-1 text, with spaces at either end
# trimmed, so only printable ASCII with no space at the ends can ever match.
_TOKEN_TEXT_RULE = (
    "the revoke token must be printable ASCII, with no space at either end: an HTTP "
    "header could never carry any other token intact, so it would never match"
)


def _token_can_be_sent(token: str) -> bool:
    return bool(token) and token == token.strip() and all(" " <= c <= "~" for c in token)


def create_validator_app(
    coordinator: Coordinator,
    signer: Any,
    revocation: Optional[RevocationRegistry] = None,
    voucher_store: Optional[VoucherStore] = None,
    revoke_token: Optional[str] = None,
    revoke_authorizer: Optional[Callable[[Request], Awaitable[bool]]] = None,
    max_body_bytes: int = MAX_HEARTBEAT_BYTES,
    max_action_leaf_hashes: int = MAX_ACTION_LEAF_HASHES,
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
      max_body_bytes: the largest heartbeat body read; larger ones get 413.
      max_action_leaf_hashes: the most action leaf hashes one heartbeat may
        carry; more get 400.

    With neither configured, POST /revoke is disabled and answers 403.
    """
    if revocation is None:
        revocation = RevocationRegistry(local_store=MemoryRevocationStore(), check_remote=False)
    if voucher_store is None:
        voucher_store = VoucherStore()

    if signer is None or getattr(signer, "_raw_priv", None) is None:
        raise ValueError("validator server requires a Signer with an Ed25519 key")
    if revoke_token is not None and not _token_can_be_sent(revoke_token):
        raise ValueError(_TOKEN_TEXT_RULE)

    app = FastAPI(title="Vouch Validator", version="1")

    async def _revoked(did: str) -> Optional[bool]:
        """The DID's revocation state, or None when the registry cannot say.

        None is treated as a refusal by every caller: no voucher is issued or
        served while revocation cannot be checked.
        """
        try:
            return bool(await revocation.is_revoked(did))
        except RevocationUnavailable:
            logger.warning("revocation status unavailable; refusing")
            return None
        except Exception as e:  # noqa: BLE001 - an unexpected store error also refuses
            logger.warning("revocation check failed (%s); refusing", type(e).__name__)
            return None

    def _sign_voucher(voucher: Dict[str, Any]) -> Dict[str, Any]:
        signed = dict(voucher)
        signed["proof"] = data_integrity.build_proof(
            signed, signer._raw_priv, signer.verification_method_id()
        )
        return signed

    def _validate_and_sign(body: Dict[str, Any], did: str, session_id: str) -> Dict[str, Any]:
        # Runs on a worker thread: a key lookup or a large Merkle tree here
        # never holds up the event loop.
        result = _normalize(coordinator.validate(body))
        if not result["ok"]:
            return result
        voucher = _sign_voucher(result["session_voucher"])
        voucher_store.put(did, session_id, voucher, now=_coordinator_now(coordinator))
        result["session_voucher"] = voucher
        return result

    @app.get("/healthz")
    async def healthz() -> Dict[str, Any]:
        return {"ok": True, "validator": signer.get_did()}

    @app.post("/heartbeat")
    async def heartbeat(request: Request) -> JSONResponse:
        raw, status = await _read_limited(request, max_body_bytes)
        if status == 413:
            return _refused("body_too_large", 413)
        if status:
            return _refused("bad_content_length")
        try:
            body = await run_in_threadpool(_parse_json, raw)
        except (ValueError, RecursionError):
            return _refused("body_not_json")
        if not isinstance(body, dict):
            return _refused("body_not_object")

        did = body.get("subject_did")
        session_id = body.get("session_id")
        if not did or not session_id:
            return _refused("missing_subject_did_or_session_id")
        if not isinstance(did, str) or not isinstance(session_id, str):
            return _refused("subject_did_and_session_id_must_be_strings")
        if len(did) > MAX_DID_LENGTH or len(session_id) > MAX_SESSION_ID_LENGTH:
            return _refused("subject_did_or_session_id_too_long")
        if "issued_at" in body and not isinstance(body["issued_at"], str):
            return _refused("issued_at_must_be_a_string")
        hashes = body.get("actionLeafHashes")
        if isinstance(hashes, list) and len(hashes) > max_action_leaf_hashes:
            return _refused("too_many_action_leaf_hashes")
        for name in ("canaryCommitment", "canaryReveal"):
            value = body.get(name)
            if isinstance(value, str) and len(value) > MAX_CANARY_LENGTH:
                return _refused(f"{name}_too_long")

        revoked = await _revoked(did)
        if revoked is None:
            return _refused("revocation_unavailable", 503)
        if revoked:
            return JSONResponse({"ok": False, "revoked": True}, status_code=403)

        # A rejected heartbeat is a valid, expected outcome, not a server error.
        result = await run_in_threadpool(_validate_and_sign, body, did, session_id)
        return JSONResponse(result, status_code=200)

    @app.get("/sessions/{did}/{session_id}")
    async def session_status(did: str, session_id: str) -> Dict[str, Any]:
        revoked = await _revoked(did)
        lapsed = _session_lapsed(coordinator, did, session_id)
        voucher = voucher_store.get(did, session_id, now=_coordinator_now(coordinator))
        status: Dict[str, Any] = {
            "subject_did": did,
            "session_id": session_id,
            "has_active_voucher": voucher is not None and not lapsed and revoked is False,
            "lapsed": lapsed,
            "revoked": revoked,
        }
        if revoked is None:
            status["error"] = "revocation_unavailable"
        return status

    @app.get("/vouchers/{did}/{session_id}")
    async def get_voucher(did: str, session_id: str, request: Request) -> Response:
        now = _coordinator_now(coordinator)
        voucher = voucher_store.get(did, session_id, now=now)
        if voucher is None:
            return JSONResponse({"error": "no_voucher_for_session"}, status_code=404)
        if _session_lapsed(coordinator, did, session_id):
            return JSONResponse({"error": "session_lapsed"}, status_code=404)
        revoked = await _revoked(did)
        if revoked is None:
            return JSONResponse({"error": "revocation_unavailable"}, status_code=503)
        if revoked:
            return JSONResponse({"error": "revoked"}, status_code=404)
        etag = _etag(voucher)
        if request.headers.get("if-none-match") == etag:
            return Response(status_code=304, headers={"ETag": etag})
        # Let caches hold the voucher briefly, never past its validUntil.
        max_age = max(0, min(30, int(_valid_until(voucher) - now.timestamp())))
        return JSONResponse(
            voucher,
            headers={
                "ETag": etag,
                "Cache-Control": f"public, max-age={max_age}, must-revalidate",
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
        raw, status = await _read_limited(request, MAX_REVOKE_BYTES)
        if status == 413:
            return JSONResponse({"error": "body_too_large"}, status_code=413)
        if status:
            return JSONResponse({"error": "bad_content_length"}, status_code=400)
        try:
            body = _parse_json(raw)
        except (ValueError, RecursionError):
            return JSONResponse({"error": "body_not_json"}, status_code=400)
        if not isinstance(body, dict):
            return JSONResponse({"error": "body_not_object"}, status_code=400)
        did = body.get("did")
        if not did or not isinstance(did, str) or len(did) > MAX_DID_LENGTH:
            return JSONResponse({"error": "missing_did"}, status_code=400)
        reason = body.get("reason") or "unspecified"
        revoked_by = body.get("revoked_by")
        if not isinstance(reason, str) or not isinstance(revoked_by, (str, type(None))):
            return JSONResponse({"error": "reason_and_revoked_by_must_be_strings"}, status_code=400)
        try:
            record = await revocation.revoke(did=did, reason=reason, revoked_by=revoked_by)
        except Exception as e:  # noqa: BLE001 - the store could not record it
            logger.warning("revocation could not be recorded (%s)", type(e).__name__)
            return JSONResponse({"error": "revocation_unavailable"}, status_code=503)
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

from .validator_flags import (  # noqa: E402 - flags live apart so the CLI needs no FastAPI
    DEFAULT_VALIDATOR_PORT,
    VALIDATOR_ACCEPT_ANY_ENV,
    VALIDATOR_AGENTS_ENV,
    VALIDATOR_HOST_ENV,
    VALIDATOR_REVOKE_TOKEN_ENV,
    add_arguments,
)

# A did:web agent's key is fetched again in the background once it is this
# old. Until a fetch succeeds, the last good key stays in use.
_KEY_REFRESH_SECONDS = 300.0
# How long to wait before fetching again after a failed fetch.
_KEY_RETRY_SECONDS = 20.0
# A heartbeat waits at most this long for a key fetch, and only one heartbeat
# per agent waits at a time: the others go on at once without the key, so
# heartbeats naming a slow host cannot tie up the worker threads.
_KEY_WAIT_SECONDS = 0.5
# Every DID document fetch must finish within this many seconds, all of it
# (the DNS lookup, connecting, TLS, headers and body), and the document may be
# at most this many bytes.
_KEY_FETCH_DEADLINE = 5.0
_KEY_FETCH_MAX_BYTES = 64 * 1024

# Sessions are forgotten once they go this many intervals without an accepted
# heartbeat (at least 10, and always after they would have lapsed).
_SESSION_IDLE_INTERVALS = 10
# The longest a voucher may last. Far longer ones overflow the date fields, and
# a voucher is meant to run out soon after the heartbeats stop.
_MAX_VOUCHER_SECONDS = 30 * 24 * 3600
_MAX_SESSIONS_PER_AGENT = 100
# All agents together. Only an open validator (--accept-any-did-key) gets near
# it: listed agents are never refused by it. A session with its cached voucher
# takes about 8.5 KB, so 20,000 sessions stay well inside 512 MiB.
_MAX_SESSIONS = 20_000


class ValidatorSetupError(ValueError):
    """The validator settings cannot work."""


class _KeyFetchError(Exception):
    """A DID document could not be fetched or read."""


def _lookup_within(url: str, timeout: float) -> List[str]:
    """Check the URL (https, public addresses only) and return the checked
    addresses, from one DNS lookup given at most `timeout` seconds."""
    from . import ssrf

    return ssrf._lookup_within(url, timeout)


def _bounded_get(
    url: str,
    *,
    deadline: float,
    max_bytes: int,
    connection: Optional[Callable[[str, int, str, float], Any]] = None,
) -> bytes:
    """GET `url` with vouch.ssrf's bounded fetch and return the body: one
    deadline for all of it (DNS lookup, connecting, TLS handshake, reading),
    a byte cap over everything received, the connection pinned to a checked
    address (each one tried in turn), and no redirects.

    `connection(host, port, ip, timeout)` replaces the HTTPS connection, for
    tests; the DNS lookup is `_lookup_within`.

    Raises:
      _KeyFetchError: any failure, including an unsafe URL.
    """
    from . import ssrf

    try:
        return ssrf._fetch(
            url,
            deadline=deadline,
            max_bytes=max_bytes,
            max_redirects=0,
            accept="application/did+json, application/json",
            lookup=_lookup_within,
            connection=connection,
        )
    except (ssrf.SSRFError, ssrf.FetchError) as e:
        raise _KeyFetchError(str(e)) from None


def _fetch_did_document(did: str) -> Any:
    """Fetch and parse a did:web DID document, with a total deadline and a
    size cap. Returns a vouch.did_web.DIDDocument.

    Raises:
      _KeyFetchError: it could not be fetched or is not a DID document.
    """
    from .did_web import DIDDocument, did_web_to_url

    try:
        url = did_web_to_url(did)
    except ValueError:
        raise _KeyFetchError("the DID is not a did:web identifier that can be fetched") from None
    raw = _bounded_get(url, deadline=_KEY_FETCH_DEADLINE, max_bytes=_KEY_FETCH_MAX_BYTES)
    try:
        data = _parse_json(raw)
    except (ValueError, RecursionError):
        raise _KeyFetchError("the DID document is not JSON") from None
    if not isinstance(data, dict):
        raise _KeyFetchError("the DID document is not a JSON object")
    try:
        return DIDDocument.from_json(data)
    except (AttributeError, TypeError):
        raise _KeyFetchError("the DID document is malformed") from None


def _key_from_document(did: str, document: Any) -> Optional[str]:
    """The agent's #key-1 from its DID document, or None when it has none."""
    for method in document.verification_methods:
        if method.id in (did + "#key-1", "#key-1"):
            if isinstance(method.public_key_multibase, str) and method.public_key_multibase:
                return method.public_key_multibase
            if isinstance(method.public_key_jwk, dict):
                return json.dumps(method.public_key_jwk)
            return None
    return None


def _short(error: BaseException) -> str:
    text = str(error) or type(error).__name__
    return text if len(text) <= 200 else text[:200] + "..."


class _AgentKeys:
    """The public keys of the accepted did:web agents, from their DID documents.

    Keys are fetched on worker threads with a total deadline and a size cap
    (see `_fetch_did_document`), at startup with `warm()` and again in the
    background every few minutes. A failed refresh keeps the last good key, so
    one network hiccup never ends an agent's session. Only when there is no
    good key yet does a heartbeat wait for a fetch: one heartbeat per agent at
    a time, for at most `_KEY_WAIT_SECONDS`. After a failure, the next fetch
    waits a short while. DIDs that are not accepted are never looked up.
    """

    def __init__(
        self,
        agents: Any,
        fetch: Optional[Callable[[str], Any]] = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._accepted = {a for a in agents if a.startswith("did:web:")}
        self._fetch = fetch
        self._clock = clock
        self._lock = threading.Lock()
        self._good: Dict[str, Tuple[float, str]] = {}
        self._failed_at: Dict[str, float] = {}
        self._inflight: Dict[str, threading.Event] = {}
        self._waiting: Set[str] = set()

    def _may_retry_locked(self, did: str, now: float) -> bool:
        failed = self._failed_at.get(did)
        return failed is None or now - failed >= _KEY_RETRY_SECONDS

    def _wait_locked(self, did: str) -> Optional[threading.Event]:
        """Start a fetch, and return it to wait on unless another heartbeat
        for this agent is already waiting (then None: go on without waiting)."""
        done = self._start_locked(did)
        if did in self._waiting:
            return None
        self._waiting.add(did)
        return done

    def _wait(self, did: str, done: threading.Event) -> Optional[str]:
        try:
            done.wait(_KEY_WAIT_SECONDS)
        finally:
            with self._lock:
                self._waiting.discard(did)
                good = self._good.get(did)
        return good[1] if good is not None else None

    def __call__(self, did: str) -> Optional[str]:
        if did not in self._accepted:
            return None
        now = self._clock()
        with self._lock:
            good = self._good.get(did)
            may_retry = self._may_retry_locked(did, now)
            if good is not None:
                if now - good[0] >= _KEY_REFRESH_SECONDS and may_retry:
                    self._start_locked(did)
                return good[1]
            if not may_retry:
                return None
            done = self._wait_locked(did)
        return self._wait(did, done) if done is not None else None

    def renew(self, did: str) -> bool:
        """Fetch an agent's key again now, after its signature did not verify
        with the key on hand: the agent may have rotated its key. Only when the
        key on hand is at least `_KEY_RETRY_SECONDS` old, and with the same
        short wait as a lookup. True when a different key came back."""
        if did not in self._accepted:
            return False
        now = self._clock()
        with self._lock:
            good = self._good.get(did)
            if good is None or now - good[0] < _KEY_RETRY_SECONDS:
                return False
            if not self._may_retry_locked(did, now):
                return False
            done = self._wait_locked(did)
        if done is None:
            return False
        key = self._wait(did, done)
        return key is not None and key != good[1]

    def warm(self) -> None:
        """Start fetching every accepted agent's key that is not known yet."""
        with self._lock:
            for did in sorted(self._accepted):
                if did not in self._good:
                    self._start_locked(did)

    def wait_idle(self, timeout: float) -> bool:
        """Wait until no fetch is running. True when none is left."""
        end = time.monotonic() + timeout
        while True:
            with self._lock:
                pending = list(self._inflight.values())
            if not pending:
                return True
            for done in pending:
                if not done.wait(max(0.0, end - time.monotonic())):
                    return False

    def _start_locked(self, did: str) -> threading.Event:
        done = self._inflight.get(did)
        if done is None:
            done = threading.Event()
            self._inflight[did] = done
            worker = threading.Thread(
                target=self._refresh, args=(did, done), name="vouch-key-fetch", daemon=True
            )
            try:
                worker.start()
            except RuntimeError as e:  # the process is at its thread limit
                # Count it as a failed fetch, so the next one is tried after
                # the retry wait, and nobody waits on a fetch that never ran.
                self._inflight.pop(did, None)
                self._failed_at[did] = self._clock()
                done.set()
                logger.warning(
                    "vouch validator: cannot start fetching the DID document of %s (%s); %s",
                    did,
                    _short(e),
                    "keeping its last good key"
                    if did in self._good
                    else f"trying again in {_KEY_RETRY_SECONDS:g} s",
                )
        return done

    def _refresh(self, did: str, done: threading.Event) -> None:
        fetch = self._fetch or _fetch_did_document
        try:
            try:
                document = fetch(did)
                if getattr(document, "id", None) != did:
                    raise _KeyFetchError("the DID document names a different DID")
            except Exception as e:  # noqa: BLE001 - every failure is handled the same way
                with self._lock:
                    self._failed_at[did] = self._clock()
                    kept = did in self._good
                logger.warning(
                    "vouch validator: cannot fetch the DID document of %s (%s); %s",
                    did,
                    _short(e),
                    "keeping its last good key"
                    if kept
                    else f"trying again in {_KEY_RETRY_SECONDS:g} s",
                )
                return
            key = _key_from_document(did, document)
            with self._lock:
                if key is None:
                    # The controller took the key out of its document: stop using it.
                    self._good.pop(did, None)
                    self._failed_at[did] = self._clock()
                else:
                    self._good[did] = (self._clock(), key)
                    self._failed_at.pop(did, None)
            if key is None:
                logger.warning("vouch validator: the DID document of %s has no #key-1", did)
        finally:
            with self._lock:
                self._inflight.pop(did, None)
            done.set()


class _SessionLimitError(Exception):
    """A new session would go over a session cap."""


class _SessionStore(HeartbeatStoreInterface):
    """Validator session state that is forgotten after a while and capped.

    A session is dropped once `idle_seconds` pass since its state last changed
    (its last accepted heartbeat, or the moment it lapsed). Each agent may hold
    `max_per_agent` sessions, and all agents together `max_total`; a heartbeat
    that would open one more is refused. Agents named in `exempt` (the
    accepted list) count toward the total but are never refused by it, so a
    crowd of other agents cannot lock them out.

    Session keys are JSON arrays [subject_did, session_id] (see
    `_AcceptedAgents._session_key`), so the agent is read back from the key.
    `on_drop(subject_did, session_id)` runs for every session dropped, so
    whatever else is kept per session (its cached voucher) goes with it.
    """

    def __init__(
        self,
        *,
        idle_seconds: float,
        max_per_agent: int,
        max_total: int,
        clock: Callable[[], datetime],
        exempt: Any = (),
        on_drop: Optional[Callable[[str, str], None]] = None,
    ) -> None:
        self._idle = float(idle_seconds)
        self._on_drop = on_drop
        self._max_per_agent = max_per_agent
        self._max_total = max_total
        self._clock = clock
        self._exempt = frozenset(exempt)
        self._lock = threading.Lock()
        self._data: "OrderedDict[str, Tuple[float, Dict[str, Any]]]" = OrderedDict()
        self._per_agent: Dict[str, int] = {}
        self._orphans: List[str] = []

    @staticmethod
    def _agent(key: str) -> str:
        try:
            return str(json.loads(key)[0])
        except (ValueError, IndexError, KeyError, TypeError):
            return key

    def _now(self) -> float:
        return self._clock().timestamp()

    def _drop_locked(self, key: str) -> None:
        del self._data[key]
        agent = self._agent(key)
        if self._on_drop is not None:
            try:
                did, session_id = json.loads(key)
            except (ValueError, TypeError):
                pass
            else:
                self._on_drop(did, session_id)
        left = self._per_agent.get(agent, 0) - 1
        if left > 0:
            self._per_agent[agent] = left
        else:
            self._per_agent.pop(agent, None)
            self._orphans.append(agent)

    def _prune_locked(self, now: float) -> None:
        # Entries move to the end whenever they change, so the oldest are first.
        while self._data:
            first = next(iter(self._data))
            if now - self._data[first][0] < self._idle:
                break
            self._drop_locked(first)

    def get(self, session_key: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            entry = self._data.get(session_key)
            if entry is None:
                return None
            if self._now() - entry[0] >= self._idle:
                self._drop_locked(session_key)
                return None
            return dict(entry[1])

    def put(self, session_key: str, state: Dict[str, Any]) -> None:
        with self._lock:
            now = self._now()
            self._prune_locked(now)
            if session_key not in self._data:
                agent = self._agent(session_key)
                if self._per_agent.get(agent, 0) >= self._max_per_agent:
                    raise _SessionLimitError("too_many_sessions_for_agent")
                if agent not in self._exempt and len(self._data) >= self._max_total:
                    raise _SessionLimitError("too_many_sessions")
                self._per_agent[agent] = self._per_agent.get(agent, 0) + 1
            self._data[session_key] = (now, dict(state))
            self._data.move_to_end(session_key)

    def delete(self, session_key: str) -> None:
        with self._lock:
            if session_key in self._data:
                self._drop_locked(session_key)

    def known_sessions(self) -> List[str]:
        with self._lock:
            self._prune_locked(self._now())
            return list(self._data.keys())

    def sessions_of(self, agent: str) -> int:
        with self._lock:
            return self._per_agent.get(agent, 0)

    def take_orphans(self) -> List[str]:
        """Agents whose last session was dropped since the last call."""
        with self._lock:
            orphans, self._orphans = self._orphans, []
            return orphans


class _AcceptedAgents(HeartbeatValidator):
    """A HeartbeatValidator that only takes heartbeats from the accepted agents:
    the listed DIDs, and any did:key agent when `accept_any_did_key` is set."""

    accepted: Tuple[str, ...] = ()
    accept_any_did_key: bool = False

    def _session_key(self, subject_did: str, session_id: str) -> str:
        # Unambiguous for any DID and session id, and the store reads the DID back.
        return json.dumps([subject_did, session_id], separators=(",", ":"))

    def validate(self, request: Dict[str, Any]) -> Any:
        subject = request.get("subject_did") if isinstance(request, dict) else None
        listed = subject in self.accepted
        any_did_key = (
            self.accept_any_did_key and isinstance(subject, str) and subject.startswith("did:key:")
        )
        if not (listed or any_did_key):
            return HeartbeatValidationResult(ok=False, reasons=["agent_not_accepted"])
        try:
            result = super().validate(request)
            renew = getattr(self.key_resolver, "renew", None)
            if listed and result.reasons == ["signature_invalid"] and renew and renew(subject):
                # The agent rotated its key: check once more with the new one.
                # The first check stopped at the signature, so nothing changed.
                result = super().validate(request)
            return result
        except _SessionLimitError as e:
            return HeartbeatValidationResult(ok=False, reasons=[str(e)])
        finally:
            self._forget_epochs()

    def _forget_epochs(self) -> None:
        """Drop the authority epochs of agents that no longer hold a session."""
        take = getattr(self.store, "take_orphans", None)
        if take is None:
            return
        for agent in take():
            with self._lock:
                if self.store.sessions_of(agent) == 0:
                    self._highest_epoch.pop(agent, None)


@contextlib.contextmanager
def _keystore_lock(key_dir: str, timeout: float = 10.0) -> Iterator[None]:
    """Hold a keystore-wide lock, so two validators starting at once on one
    keystore cannot both make an identity. The operating system releases it
    when the holder exits."""
    from .keys import _try_lock, _unlock

    fd = os.open(os.path.join(key_dir, ".create.lock"), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        deadline = time.monotonic() + timeout
        while True:
            try:
                _try_lock(fd)
                break
            except OSError:
                if time.monotonic() > deadline:
                    raise ValidatorSetupError(
                        "another vouch validator is making an identity in this keystore; try again"
                    ) from None
                time.sleep(0.05)
        try:
            yield
        finally:
            _unlock(fd)
    finally:
        os.close(fd)


def _new_did_key_identity() -> Any:
    """A fresh Ed25519 identity whose DID is the did:key of its own key."""
    from .keys import generate_identity
    from .multikey import encode_ed25519_public

    identity = generate_identity()
    x = json.loads(identity.public_key_jwk)["x"]
    raw = base64.urlsafe_b64decode(x + "=" * (-len(x) % 4))
    identity.did = "did:key:" + encode_ed25519_public(raw)
    return identity


def _keystore_files(key_dir: str) -> List[str]:
    """The keystore's *.json entries that are regular files. Anything else (a
    directory, a link, a FIFO) is not an identity, so it is passed over
    without a word, like a hidden file, by the same rule as
    KeyManager.list_identities."""
    import stat

    files = []
    for path in sorted(glob.glob(os.path.join(glob.escape(key_dir), "*.json"))):
        try:
            if stat.S_ISREG(os.lstat(path).st_mode):
                files.append(path)
        except OSError:  # gone since the listing
            continue
    return files


def _create_if_empty(km: Any, passphrase: Optional[str]) -> Optional[str]:
    """Make a did:key identity when the keystore holds no identity file at
    all. Returns the new DID, or None when the keystore was not empty."""
    if _keystore_files(km.key_dir):
        return None
    with _keystore_lock(km.key_dir):
        if _keystore_files(km.key_dir):
            return None
        identity = _new_did_key_identity()
        km.create_identity(identity, passphrase)
        return identity.did


def _check_keystore_files(key_dir: str) -> None:
    """Refuse a keystore holding an identity file that cannot be read, rather
    than quietly looking past it."""
    from .keys import IdentityError, _is_locked_data, _read_json_file

    for path in _keystore_files(key_dir):
        try:
            data = _read_json_file(path)
            _is_locked_data(data)
            if not isinstance(data.get("id"), str) or not data["id"]:
                raise IdentityError("identity file is damaged: it names no DID")
        except (OSError, IdentityError) as e:
            raise ValidatorSetupError(
                f"cannot use the keystore: {path}: {e}. Restore the file from a backup, or "
                f"move it out of {key_dir} if it is not an identity. --create-identity makes "
                "a new identity only when the keystore is empty"
            ) from None


_NO_KEY_MESSAGE = (
    "no signing key found in the keystore: start with --create-identity to make a validator "
    "identity there and keep it, or pass --key <file>. For a local trial, "
    "--dev --did did:web:localhost uses a throwaway key"
)


def _validator_identity(args: Any) -> Tuple[str, str, Optional[str]]:
    """The validator's own DID, its private JWK, and the DID of an identity made
    just now (None when none was made)."""
    from .keys import KeyManager, passphrase_from_env
    from .sidecar import (
        DID_ENV,
        PASSPHRASE_ENV,
        PRIVATE_KEY_ENV,
        SEED_ENV,
        SidecarError,
        resolve_identity,
    )

    env_key = bool(os.environ.get(PRIVATE_KEY_ENV) or os.environ.get(SEED_ENV))
    passphrase = passphrase_from_env()
    created: Optional[str] = None
    if not (args.key or args.dev or env_key):
        km = KeyManager()
        chosen = args.did or os.environ.get(DID_ENV) or None
        if args.create_identity and not chosen:
            created = _create_if_empty(km, passphrase)
        if not chosen:
            _check_keystore_files(km.key_dir)
            stored = sorted({entry["did"] for entry in km.list_identities()})
            if not stored:
                raise ValidatorSetupError(_NO_KEY_MESSAGE)
            chosen = stored[0] if len(stored) == 1 else None
        if chosen and not passphrase and km.is_locked(chosen):
            raise ValidatorSetupError(
                f"the identity for {chosen} is locked with a passphrase, and vouch validator "
                f"never asks for one: set {PASSPHRASE_ENV} when you start it"
            )
    try:
        resolved = resolve_identity(
            did=args.did, key_path=args.key, dev=args.dev, ask_passphrase=None
        )
    except SidecarError as e:
        message = str(e)
        if args.key and "locked with a passphrase" in message:
            message = (
                "the key file is locked with a passphrase. Put it in the keystore and start "
                f"vouch validator with --did <its DID> and {PASSPHRASE_ENV} set"
            )
        raise ValidatorSetupError(message) from None
    return resolved.did, resolved.private_jwk, created


def _accepts_text(agents: Any, any_did_key: bool) -> str:
    parts = list(agents)
    if any_did_key:
        parts.append("any did:key agent")
    return ", ".join(parts)


_DID_WEB_HOST = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?(?::[0-9]{1,5})?", re.ASCII)


def _check_agent(agent: str) -> None:
    """Refuse an --agent value the validator could not use safely."""
    if not agent.startswith(("did:key:", "did:web:")):
        raise ValidatorSetupError(f"--agent {agent}: only did:key and did:web agents")
    if len(agent) > MAX_DID_LENGTH:
        raise ValidatorSetupError(f"--agent: a DID may be at most {MAX_DID_LENGTH} characters")
    if agent.startswith("did:web:"):
        host = urllib.parse.unquote(agent[len("did:web:") :].split(":", 1)[0])
        if not host.isascii():
            # Python reads international names by the older IDNA 2003 rules,
            # which can turn one name into another (fa%C3%9F.de into fass.de).
            raise ValidatorSetupError(
                f"--agent {agent}: the host {host!r} is not plain ASCII. Write an "
                "international domain name in its punycode form (xn--...)"
            )
        if not _DID_WEB_HOST.fullmatch(host):
            raise ValidatorSetupError(f"--agent {agent}: {host!r} is not a host name")
    if not re.fullmatch(r"[!-~]+", agent):
        raise ValidatorSetupError(f"--agent {agent!r}: a DID is printable ASCII with no spaces")


def build_validator(args: Any) -> Tuple[FastAPI, str]:
    """Turn `vouch validator` flags into the app and the validator's DID.

    Raises:
      ValidatorSetupError: the settings cannot work.
    """
    from .sidecar import SidecarError, is_loopback_host, parse_duration
    from .signer import Signer

    for agent in args.agents:
        _check_agent(agent)
    try:
        interval = parse_duration(args.interval)
        voucher_seconds = parse_duration(args.voucher_validity)
    except SidecarError as e:
        raise ValidatorSetupError(str(e)) from None
    if interval < 1 or voucher_seconds < 1:
        raise ValidatorSetupError("--interval and --voucher-validity must be at least 1 second")
    if voucher_seconds > _MAX_VOUCHER_SECONDS:
        raise ValidatorSetupError(
            f"--voucher-validity ({args.voucher_validity}) is too long: a voucher may last at "
            f"most {_MAX_VOUCHER_SECONDS // 3600}h (30 days)"
        )
    if voucher_seconds < interval:
        raise ValidatorSetupError(
            f"--voucher-validity ({args.voucher_validity}) is shorter than --interval "
            f"({args.interval}), so every voucher would run out before the next heartbeat. "
            "Make it a little longer than the interval"
        )
    if args.max_missed < 0:
        raise ValidatorSetupError("--max-missed cannot be negative")
    token_text = os.environ.get(VALIDATOR_REVOKE_TOKEN_ENV, "")
    if token_text and not _token_can_be_sent(token_text):
        raise ValidatorSetupError(f"{VALIDATOR_REVOKE_TOKEN_ENV}: {_TOKEN_TEXT_RULE}")

    any_did_key = bool(getattr(args, "accept_any_did_key", False)) or not args.agents
    if not args.agents and not getattr(args, "accept_any_did_key", False):
        if not is_loopback_host(args.host):
            raise ValidatorSetupError(
                f"refusing to listen on {args.host!r} with no --agent: any did:key agent that "
                "can reach this address would get vouchers. Name the accepted agents with "
                f"--agent (or {VALIDATOR_AGENTS_ENV}), or pass --accept-any-did-key "
                f"({VALIDATOR_ACCEPT_ANY_ENV}=1) to accept any did:key agent on purpose"
            )

    did, private_jwk, created = _validator_identity(args)
    signer = Signer(private_key=private_jwk, did=did)
    agent_keys = _AgentKeys(args.agents)
    validator = _AcceptedAgents(
        validator_did=did,
        key_resolver=agent_keys,
        interval_seconds=float(interval),
        max_missed_intervals=args.max_missed,
        voucher_valid_seconds=voucher_seconds,
    )
    validator.accepted = tuple(args.agents)
    validator.accept_any_did_key = any_did_key
    vouchers = VoucherStore()
    validator.store = _SessionStore(
        # Forget a session only once it has been quiet for 10 intervals, after
        # it would have lapsed, after any heartbeat that could be replayed into
        # it is too old to be accepted, and after its voucher ran out.
        idle_seconds=max(
            max(_SESSION_IDLE_INTERVALS, args.max_missed + 3) * interval,
            validator.max_request_age_seconds + validator.max_clock_skew_seconds + interval,
            voucher_seconds,
        ),
        max_per_agent=_MAX_SESSIONS_PER_AGENT,
        max_total=_MAX_SESSIONS,
        clock=lambda: validator.clock(),
        exempt=args.agents,
        on_drop=vouchers.delete,
    )
    token = os.environ.pop(VALIDATOR_REVOKE_TOKEN_ENV, "") or None
    for name in (
        "VOUCH_ED25519_SEED",
        "VOUCH_PRIVATE_KEY",
        "VOUCH_KEY_PASSPHRASE",
        "VOUCH_KEY_PASSWORD",
    ):
        os.environ.pop(name, None)
    app = create_validator_app(
        coordinator=validator, signer=signer, voucher_store=vouchers, revoke_token=token
    )
    app.state.agent_keys = agent_keys
    app.state.accepts = _accepts_text(args.agents, any_did_key)
    app.state.created_identity = created
    return app, did


def run(args: Any) -> int:
    """Start `vouch validator` and serve until interrupted. Returns an exit code."""
    import sys

    try:
        import uvicorn
    except ImportError:
        print(
            'vouch validator needs the server packages: pip install "vouch-protocol[server]"',
            file=sys.stderr,
        )
        return 1
    try:
        app, did = build_validator(args)
    except (ValidatorSetupError, ValueError, OSError) as e:
        print(f"vouch validator: {e}", file=sys.stderr)
        return 1
    if app.state.created_identity:
        from .keys import KeyManager

        print(
            json.dumps(
                {
                    "msg": "made a new validator identity; keep its keystore",
                    "validator": app.state.created_identity,
                    "keystore": KeyManager().key_dir,
                }
            ),
            flush=True,
        )
    # Fetch the listed did:web agents' keys now, before the first heartbeat.
    # A failure here is logged and retried later; it never stops the start.
    try:
        app.state.agent_keys.warm()
    except Exception as e:  # noqa: BLE001 - the keys are fetched again on demand
        logger.warning("vouch validator: cannot start fetching agent keys (%s)", _short(e))
    print(
        json.dumps(
            {
                "msg": "validator listening",
                "address": f"{args.host}:{args.port}",
                "validator": did,
                "accepts": app.state.accepts,
            }
        ),
        flush=True,
    )
    uvicorn.run(app, host=args.host, port=args.port, log_level="warning")
    return 0


__all__ = [
    "DEFAULT_VALIDATOR_PORT",
    "MAX_ACTION_LEAF_HASHES",
    "MAX_HEARTBEAT_BYTES",
    "VALIDATOR_ACCEPT_ANY_ENV",
    "VALIDATOR_AGENTS_ENV",
    "VALIDATOR_HOST_ENV",
    "VALIDATOR_REVOKE_TOKEN_ENV",
    "ValidatorSetupError",
    "VoucherStore",
    "add_arguments",
    "build_validator",
    "create_validator_app",
    "run",
]
