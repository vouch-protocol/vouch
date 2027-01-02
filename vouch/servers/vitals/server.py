"""
Reference vitals service transport for the Heartbeat Protocol (Specification §11.3).

A single-region HTTP server that puts the existing continuous-trust runtime
(HeartbeatVitals, HeartbeatQuorum) on the wire so an agent can renew trust,
read its session status, fetch its published LivePass, and so an authority
can revoke a DID. It is a clean reference, not production infrastructure: session
state is the existing pluggable in-memory store, and there is no Raft, no
multi-region, no multi-tenancy, and no hosting. Those belong to the commercial
layer.

It speaks plain HTTP. Terminate TLS in front of it (a reverse proxy or load
balancer) whenever agents reach it over a network. Behind a proxy that passes
the public Host header on to a vitals service listening on this machine only, name
that host with `allowed_hosts` (`--allowed-host`).

Endpoints:
  POST /heartbeat                     submit a signed heartbeat, get a signed live pass
  GET  /sessions/{did}/{session_id}   session status
  GET  /live-passes/{did}/{session_id}   the last issued live pass while it is current
  POST /revoke                        revoke a DID (requires the configured credential)
  POST /count                         count one job card call for a guard on
                                      another server (with --counter)
  POST /still-allowed                 whether a call's job card was stopped
  POST /stop                          the owner's signed stop of one job card
  POST /requests                      a job card's open requests (owner-signed)
  POST /approve                       the owner's signed yes to one request
  POST /pause                         the owner's signed word pausing one agent
  POST /resume                        the owner's signed word letting it go on
  POST /report                        tries outside a card, from a named guard
  POST /family                        a job card's family now (owner-signed)
  POST /family/events                 the family as a live stream (owner-signed)
  POST /family/code                   a one-time code for the family page
  GET  /family/view                   the live family page (this machine only)
  POST /reset                         clear one session, a lapse or a broken chain
                                      included (requires the same credential);
                                      {"unlisted_lapsed": true} clears every lapsed
                                      session of agents that are not listed
  GET  /healthz                       liveness: the vitals service's DID, its
                                      quorum members and max_missed

POST /heartbeat answers 200 with {"ok": true, "livePass": {...},
"reasons": []} when a live pass is issued, and a 4xx with the reasons in the same
shape when it is not: 400 for a request it cannot read, 403 for a revoked
agent (or a Host it does not serve), 413 for a body too large, 415 for a body
that is not Content-Type application/json, and 422 for a heartbeat the
vitals service refused (stale, broken chain, lapsed, wrong audience, and so on).
503 means revocation could not be checked. Echoed reasons are cut short. A
refusal for a broken canary chain also carries "evidence": the signed
heartbeats that broke it (at most two, each 4 KiB at most), so the agent can
check the claim.

GET /sessions and GET /live-passes need no credential: anyone who can reach the
vitals service can learn whether a DID's session is live, lapsed, broken (its canary
chain) or revoked, and fetch its current live pass (a live pass is useless without
the agent's own key). Keep the vitals service on a network you trust if that status
is sensitive. A lapsed or broken session has no current live pass: its cached
live pass is dropped the moment it latches, and it stays that way until an
operator clears it with POST /reset {"did": ..., "session_id": ...}.

Revocations made with POST /revoke live in the vitals service's memory, and
`vouch vitals` also keeps them in a file in its data directory, so a
restart keeps them. A revocation that is enforced but could not be written to
the file answers 503 with "revoked_not_saved": it holds until a restart, so
fix the folder and revoke again. Replicas do not share them: revoke at every
replica, or give all of them one RevocationRegistry.

The data directory belongs to one vitals service. `vouch vitals` refuses to
start on a folder another vitals service holds (it keeps a lock on it while it
runs), on a folder other users can change or that another user owns, and on
one it cannot write to. Before each write it reads the file again under a
file lock and keeps any revocation it finds there.

The coordinator is either a HeartbeatVitals (single vitals service) or a
HeartbeatQuorum (M-of-N). Both expose validate(request); this server normalizes
their result shapes and signs the issued live pass with the server's own key,
which must belong to one of the coordinator's vitals services. Validation runs on a
worker thread, so a slow check never holds up the other requests.
"""

from __future__ import annotations

import base64
import contextlib
import errno
import glob
import hashlib
import functools
import hmac
import json
import logging
import os
import re
import stat
import threading
import time
import urllib.parse
from collections import OrderedDict
from datetime import datetime, timezone
from typing import (
    Any,
    Awaitable,
    Callable,
    Dict,
    Iterator,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
    Union,
)

from vouch import _steady_math
from vouch._durable import fsync_dir as _fsync_dir
from vouch._durable import make_folders
from vouch._extras import require as _require

_require("vitals", "the vitals service server", "fastapi", "starlette")

from fastapi import FastAPI, Request, Response  # noqa: E402
from fastapi.responses import JSONResponse  # noqa: E402
from starlette.concurrency import run_in_threadpool  # noqa: E402

from vouch._paths import path_as_found
from vouch.status.authority import MAX_AUTHORITY_STATE_BYTES, parse_authority_state_text
from vouch.heartbeat.session import (
    MAX_EVIDENCE_ITEMS,
    HeartbeatError,
    SessionLimitError,
    _MAX_ACTIONS_PER_HEARTBEAT,
    _parse_iso,
)
from vouch.heartbeat.vitals import (
    HeartbeatValidationResult,
    HeartbeatVitals,
    MemoryHeartbeatStore,
    _raw_public_key,
)
from vouch.heartbeat.lineage import LineageError, LineageRegistry
from vouch.heartbeat.quorum import HeartbeatQuorum
from vouch.status.registry import (
    MemoryRevocationStore,
    RevocationRecord,
    RevocationRegistry,
    RevocationUnavailable,
)
from vouch.credential import sign_live_pass
from vouch.crypto.ed25519_check import raw_public_key
from vouch.crypto.multikey import encode_ed25519_public
from vouch.crypto.record_proofs import POST_QUANTUM_REASONS, check_signer
from vouch.policy._revoked import RevokedList, refused_by
from vouch.heartbeat.job_freezes import UNFREEZE_ACTION as _UNFREEZE_ACTION

logger = logging.getLogger("vouch.vitals")

Coordinator = Union[HeartbeatVitals, HeartbeatQuorum]

# A heartbeat is under 1 KiB plus about 47 bytes for each action leaf hash, so
# a body of 1 MiB holds the largest number of leaf hashes accepted with room
# to spare. Anything larger is refused before it is read in full.
MAX_HEARTBEAT_BYTES = 1024 * 1024
# The most action leaf hashes the SDK's sessions put in one heartbeat.
MAX_ACTION_LEAF_HASHES = _MAX_ACTIONS_PER_HEARTBEAT
MAX_REVOKE_BYTES = 16 * 1024
# Values kept for every session are bounded, so the session cap bounds memory.
MAX_DID_LENGTH = 1024
MAX_SESSION_ID_LENGTH = 256
# A canary commitment or reveal is 44 characters ("u" and 32 bytes, base64url).
MAX_CANARY_LENGTH = 128
# Reasons sent back are cut to this many characters, and at most this many.
MAX_REASON_CHARS = 200
MAX_REASONS = 16


def _refuse_constant(name: str) -> Any:
    raise ValueError(f"{name} is not allowed in JSON")


def _parse_json(raw: bytes) -> Any:
    return json.loads(raw, parse_constant=_refuse_constant)


#: The largest job pass request read, in bytes. It carries the whole job card,
#: which names two or three ML-DSA keys of 1.8 KB each.
MAX_JOB_PASS_REQUEST_BYTES = 128 * 1024
#: The largest unfreeze read, in bytes: a job card and the owner's word.
MAX_UNFREEZE_BYTES = 128 * 1024
#: The action of the owner's signed word that lifts a job pass freeze.
UNFREEZE_ACTION = _UNFREEZE_ACTION


def _valid_until(live_pass: Dict[str, Any]) -> float:
    """The live pass's validUntil as a POSIX time. A live pass without a readable
    one counts as already expired, so it is never served."""
    try:
        return _parse_iso(live_pass["validUntil"]).timestamp()
    except (KeyError, TypeError, ValueError):
        return float("-inf")


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class LivePassStore:
    """In-memory cache of the last issued live pass per (subject_did, session_id).

    A live pass is served only until its validUntil passes. Expired live passes are
    dropped as new ones come in, so the cache does not grow without bound.
    """

    def __init__(self) -> None:
        self._data: "OrderedDict[Tuple[str, str], Tuple[float, Dict[str, Any]]]" = OrderedDict()
        self._lock = threading.Lock()

    def put(
        self,
        did: str,
        session_id: str,
        live_pass: Dict[str, Any],
        now: Optional[datetime] = None,
    ) -> None:
        moment = (now or _utc_now()).timestamp()
        key = (did, session_id)
        with self._lock:
            # Live passes are added in time order and share one validity window,
            # so the expired ones are at the front.
            while self._data:
                first = next(iter(self._data))
                if self._data[first][0] > moment:
                    break
                del self._data[first]
            self._data[key] = (_valid_until(live_pass), live_pass)
            self._data.move_to_end(key)

    def get(
        self, did: str, session_id: str, now: Optional[datetime] = None
    ) -> Optional[Dict[str, Any]]:
        """The live pass, or None when there is none or it has expired."""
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


def _bounded(reasons: Any) -> List[str]:
    """Reasons as short strings: a reason may quote what the client sent, and
    the client never gets a large echo of its own input back."""
    out = []
    for reason in list(reasons or [])[:MAX_REASONS]:
        text = str(reason)
        out.append(text if len(text) <= MAX_REASON_CHARS else text[:MAX_REASON_CHARS] + "...")
    return out


def _normalize(result: Any) -> Dict[str, Any]:
    """Flatten a HeartbeatValidationResult or QuorumResult into a dict."""
    out: Dict[str, Any] = {"ok": bool(result.ok), "livePass": result.live_pass}
    # Single-vitals result carries reasons; quorum result carries the tally.
    if hasattr(result, "reasons"):
        out["reasons"] = _bounded(result.reasons)
    evidence = getattr(result, "evidence", None)
    if isinstance(evidence, list) and evidence:
        # The signed heartbeats that broke the session's canary chain, so the
        # agent can check the claim (each already bounded by the vitals service).
        out["evidence"] = [e for e in evidence[:MAX_EVIDENCE_ITEMS] if isinstance(e, dict)]
    equivocation = getattr(result, "equivocation", None)
    if isinstance(equivocation, dict):
        # The proof that froze the agent: two openings its key signed.
        out["equivocation"] = equivocation
    head = getattr(result, "lineage_head", None)
    if isinstance(head, dict):
        # The agent's chain head here, with its signed opening, so the agent
        # can tell its own head from another key holder's.
        out["lineageHead"] = head
    warnings = getattr(result, "warnings", None)
    if isinstance(warnings, list) and warnings:
        # Session lineage in report mode: what enforce mode would refuse.
        out["warnings"] = _bounded(warnings)
    if hasattr(result, "rejections"):
        out["rejections"] = {
            str(did)[:MAX_REASON_CHARS]: _bounded(reasons)
            for did, reasons in list(dict(result.rejections).items())[:MAX_REASONS]
        }
        out["reasons"] = out.get("reasons") or ([] if result.ok else ["quorum_not_met"])
        out["threshold"] = result.threshold
        out["votes_for"] = result.votes_for
        out["approving_dids"] = list(result.approving_dids)
    return out


def _coordinator_dids(coordinator: Any) -> List[str]:
    """The vitals service DIDs a coordinator issues live passes as."""
    if isinstance(coordinator, HeartbeatQuorum):
        return [qv.vitals.vitals_did for qv in coordinator.vitals_services]
    did = getattr(coordinator, "vitals_did", None)
    return [did] if isinstance(did, str) else []


def _names_to_use(coordinator: Any, signer: Any) -> List[str]:
    """The vitals service DIDs an agent names in a heartbeat's audience here: every
    member of a quorum, else this vitals service."""
    members = getattr(coordinator, "quorum_members", None)
    if not members and isinstance(coordinator, HeartbeatQuorum):
        members = _coordinator_dids(coordinator)
    return list(members) if members else [signer.did]


def _names_no_vitals(result: Dict[str, Any]) -> bool:
    """Whether a refusal says the heartbeat named no vitals service (for a quorum
    run in one process, what any of its vitals services said)."""
    said = [result.get("reasons")] + list((result.get("rejections") or {}).values())
    return any("audience_missing" in (reasons or []) for reasons in said)


def _coordinator_now(coordinator: Any) -> datetime:
    """The coordinator's clock (injectable in tests), or the system clock."""
    vitals_services = getattr(coordinator, "vitals_services", None)
    source = vitals_services[0].vitals if vitals_services else coordinator
    clock = getattr(source, "clock", None)
    now = clock() if callable(clock) else _utc_now()
    return now.astimezone(timezone.utc)


LATCH_LAPSED = "session_lapsed"
LATCH_BROKEN = "canary_chain_broken"
LATCH_SUPERSEDED = "session_superseded"


def _coordinator_max_missed(coordinator: Any) -> Optional[int]:
    """How many heartbeats a session may miss here before it lapses, which is
    how many earlier canary reveals an agent should send (for a
    HeartbeatQuorum, the largest of its vitals services' limits)."""
    limit = getattr(coordinator, "max_missed_intervals", None)
    if isinstance(limit, int) and not isinstance(limit, bool):
        return limit
    found = [
        getattr(getattr(qv, "vitals", None), "max_missed_intervals", None)
        for qv in getattr(coordinator, "vitals_services", None) or []
    ]
    limits = [n for n in found if isinstance(n, int) and not isinstance(n, bool)]
    return max(limits) if limits else None


def _session_latch(coordinator: Any, did: str, session_id: str) -> Optional[str]:
    """Why the session can no longer renew, or None while it can: it lapsed
    ("session_lapsed") or its canary chain broke ("canary_chain_broken"). For
    a quorum, when the vitals services that still hold it live can no longer reach
    the threshold."""

    def latch(vitals: Any) -> Optional[str]:
        try:
            state = vitals.session_state(did, session_id)
        except AttributeError:
            return None
        if not state:
            return None
        if state.get("canary_broken"):
            return LATCH_BROKEN
        if state.get("lapsed"):
            return LATCH_LAPSED
        if state.get("superseded"):
            return LATCH_SUPERSEDED
        return None

    if isinstance(coordinator, HeartbeatQuorum):
        latches = [latch(qv.vitals) for qv in coordinator.vitals_services]
        live = _steady_math.exact_total(
            qv.weight for qv, why in zip(coordinator.vitals_services, latches) if why is None
        )
        if live >= coordinator.threshold:
            return None
        for reason in (LATCH_BROKEN, LATCH_SUPERSEDED):
            if reason in latches:
                return reason
        return LATCH_LAPSED
    return latch(coordinator)


def _vitals_of(coordinator: Any) -> List[Any]:
    """The HeartbeatVitals a coordinator runs."""
    if isinstance(coordinator, HeartbeatQuorum):
        return [qv.vitals for qv in coordinator.vitals_services]
    return [coordinator]


class _RateLimit:
    """A small token bucket: `rate` requests a second, `burst` at once."""

    def __init__(self, rate: float, burst: int) -> None:
        self._rate = rate
        self._burst = float(burst)
        self._tokens = float(burst)
        self._at = time.monotonic()
        self._lock = threading.Lock()

    def take(self) -> bool:
        with self._lock:
            now = time.monotonic()
            self._tokens = min(self._burst, self._tokens + (now - self._at) * self._rate)
            self._at = now
            if self._tokens < 1:
                return False
            self._tokens -= 1
            return True


class _ClientRateLimit:
    """A token bucket per client (`rate` a second, `burst` at once), for at
    most `max_clients` clients at a time (the least recently seen go first)."""

    def __init__(self, rate: float, burst: int, max_clients: int = 4096) -> None:
        self._rate = rate
        self._burst = float(burst)
        self._max_clients = max_clients
        self._buckets: "OrderedDict[str, Tuple[float, float]]" = OrderedDict()
        self._lock = threading.Lock()

    def take(self, client: str) -> bool:
        with self._lock:
            now = time.monotonic()
            tokens, at = self._buckets.pop(client, (self._burst, now))
            tokens = min(self._burst, tokens + (now - at) * self._rate)
            allowed = tokens >= 1
            if allowed:
                tokens -= 1
            self._buckets[client] = (tokens, now)
            while len(self._buckets) > self._max_clients:
                self._buckets.popitem(last=False)
            return allowed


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


def _is_json(request: Request) -> bool:
    media = request.headers.get("content-type", "").split(";", 1)[0].strip(" \t").lower()
    return media == "application/json"


class _HostGuard:
    """ASGI middleware: answer only requests whose Host header names a host
    this vitals service serves. A vitals service on this machine only answers Host names
    of this machine (and any `allowed`), so a web page cannot reach it through
    DNS rebinding; one that lists `allowed` answers only those."""

    def __init__(self, app: Any, loopback_only: bool, allowed: Sequence[str]) -> None:
        self.app = app
        self._loopback_only = loopback_only
        self._allowed = frozenset(h.lower() for h in allowed)

    def _ok(self, scope: Dict[str, Any]) -> bool:
        from vouch.servers.common import host_name as _host_name
        from vouch.servers.common import is_loopback_host

        header = None
        for name, value in scope.get("headers") or []:
            if name == b"host":
                header = value.decode("latin-1")
                break
        if header is None:
            return False
        if self._allowed and header.lower() in self._allowed:
            return True
        host = _host_name(header)
        if host is None:
            return False
        if self._allowed and host.lower() in self._allowed:
            return True
        if self._loopback_only:
            return is_loopback_host(host)
        return not self._allowed

    async def __call__(self, scope: Dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") == "http" and not self._ok(scope):
            response = JSONResponse({"ok": False, "reasons": ["host_not_allowed"]}, 403)
            await response(scope, receive, send)
            return
        await self.app(scope, receive, send)


# HTTP headers carry the token as Latin-1 text, with spaces at either end
# trimmed, so only printable ASCII with no space at the ends can ever match.
_TOKEN_TEXT_RULE = (
    "the revoke token must be printable ASCII, with no space at either end: an HTTP "
    "header could never carry any other token intact, so it would never match"
)


def _token_can_be_sent(token: str) -> bool:
    return bool(token) and token == token.strip() and all(" " <= c <= "~" for c in token)


def create_vitals_app(
    coordinator: Coordinator,
    signer: Any,
    revocation: Optional[RevocationRegistry] = None,
    revoked_list: Optional[RevokedList] = None,
    live_pass_store: Optional[LivePassStore] = None,
    revoke_token: Optional[str] = None,
    revoke_authorizer: Optional[Callable[[Request], Awaitable[bool]]] = None,
    max_body_bytes: int = MAX_HEARTBEAT_BYTES,
    max_action_leaf_hashes: int = MAX_ACTION_LEAF_HASHES,
    co_signers: Optional[Sequence[Any]] = None,
    loopback_only: bool = False,
    allowed_hosts: Optional[Sequence[str]] = None,
    counter: Optional[Any] = None,
    count_token: Optional[str] = None,
    post_quantum: bool = True,
) -> FastAPI:
    """
    Build the vitals service FastAPI app.

    Args:
      coordinator: a HeartbeatVitals or HeartbeatQuorum.
      signer: a vouch.Signer used to sign issued live passes. Its DID must be the
        vitals service's DID (for a quorum, one of its vitals services' DIDs): a live pass
        is signed only when that vitals service approved it.
      revocation: a RevocationRegistry. Defaults to a local-only memory registry
        (no remote .well-known lookups) so the reference server is self-contained.
      revoked_list: the policy's own list of revoked agents (`vouch revoke`),
        read again for each request.
      live_pass_store: where issued live passes are cached for GET /live-passes.
      revoke_token: a shared secret; POST /revoke then requires
        `Authorization: Bearer <revoke_token>`.
      revoke_authorizer: an async callable deciding whether a /revoke request is
        authorized (for example, checking a signed request or mTLS identity).
        When both are given, both must allow.
      max_body_bytes: the largest heartbeat body read; larger ones get 413.
      max_action_leaf_hashes: the most action leaf hashes one heartbeat may
        carry; more get 400 (`too_many_action_leaf_hashes`). The default is
        the most a HeartbeatSession puts in one heartbeat.
      co_signers: for a quorum run in one process, the Signers of the other
        vitals services. Each one that approved adds its own proof to the live pass,
        so verifiers can count M of N with
        `vouch.heartbeat.live_pass.verify_live_pass_quorum`.
      loopback_only: answer only requests whose Host header names this machine
        (set it when listening on a loopback address).
      allowed_hosts: host names (optionally with a port) the Host header may
        name, for example the public name a TLS proxy passes on.
      counter: a ``vouch.servers.vitals.count.VitalsCounter``. With it, POST
        /count counts job card calls for guards on other servers, in its one
        store, with /still-allowed, /stop, /requests, /approve, /pause,
        /resume, /report and the family view (/family). Without it, those
        routes answer 404.
      count_token: a shared secret; every counter route then requires
        ``Authorization: Bearer <count_token>``. ``vouch vitals`` requires it
        when it listens beyond this machine.
      post_quantum: sign each live pass with both of the signer's keys,
        Ed25519 and ML-DSA. False signs with the Ed25519 key alone, for
        guards on an older version.

    With neither `revoke_token` nor `revoke_authorizer`, POST /revoke is
    disabled and answers 403.

    Raises:
      ValueError: the signer cannot sign, or is not one of the coordinator's
        vitals services; a co-signer is not either; the revoke token can never match.
    """
    if revocation is None:
        revocation = RevocationRegistry(local_store=MemoryRevocationStore(), check_remote=False)
    if live_pass_store is None:
        live_pass_store = LivePassStore()

    if signer is None or getattr(signer, "_raw_priv", None) is None:
        raise ValueError("vitals service server requires a Signer with an Ed25519 key")
    if revoke_token is not None and not _token_can_be_sent(revoke_token):
        raise ValueError(_TOKEN_TEXT_RULE)
    if count_token is not None and not _token_can_be_sent(count_token):
        raise ValueError(_TOKEN_TEXT_RULE.replace("revoke token", "count token"))
    if counter is not None and getattr(counter, "vitals", None) != signer.did:
        raise ValueError("the counter must sign as this vitals service")
    members = _coordinator_dids(coordinator)
    if signer.did not in members:
        raise ValueError(
            f"the signer's DID ({signer.did}) must be the vitals service's DID "
            f"(one of {', '.join(members) or 'none'}): a live pass is signed only by a "
            "vitals service that issues it"
        )
    signers = [signer]
    if counter is not None and hasattr(counter, "job_frozen"):
        # The counter refuses every job pass of an agent whose passes are
        # frozen, even one given before the freeze.
        def _frozen(did: str) -> bool:
            return any(
                one.job_frozen(did) for one in _vitals_of(coordinator) if hasattr(one, "job_frozen")
            )

        counter.job_frozen = _frozen
    for extra in co_signers or ():
        if getattr(extra, "_raw_priv", None) is None or extra.did not in members:
            raise ValueError(
                "every co-signer must be a Signer of one of the quorum's vitals services"
            )
        if any(extra.did == known.did for known in signers):
            raise ValueError(f"two signers for one vitals service: {extra.did}")
        signers.append(extra)
    for each in signers:
        check_signer(each, post_quantum)
    # A vitals service never gives a pass to its own identity: a heartbeat
    # signed as its own DID, or with its own key under another DID, is refused.
    for vitals in _vitals_of(coordinator):
        for each in signers:
            if vitals.vitals_did == each.did:
                vitals._refuse_own = True
                vitals._own_key = _raw_public_key(each)

    app = FastAPI(title="Vouch Vitals service", version="1")
    if loopback_only or allowed_hosts:
        app.add_middleware(
            _HostGuard, loopback_only=loopback_only, allowed=list(allowed_hosts or ())
        )

    def _listed(did: Any) -> bool:
        """Whether this server's own list names the DID.

        Raises:
          RevocationUnavailable: the list cannot be used.
        """
        if revoked_list is None or not did:
            return False
        found = refused_by(revoked_list.text(), {"issuer": did})
        if found is not None and found[0] == "revoked_list_unavailable":
            raise RevocationUnavailable("this server's revoked list cannot be used")
        return found is not None

    def _authority_revoked(live_pass: Dict[str, Any]) -> bool:
        """Whether a live pass says what an authority said that is revoked now:
        in this server's own list, or by the caller's own answer."""
        did = live_pass["credentialSubject"].get("authorityIssuer")
        own = (getattr(each, "is_revoked", None) for each in _vitals_of(coordinator))
        return bool(did) and (_listed(did) or any(asked(did) for asked in own if asked))

    if revoked_list is not None:
        for each in _vitals_of(coordinator):
            if hasattr(each, "is_revoked"):
                own = each.is_revoked  # the caller's own answer goes on counting
                each.is_revoked = lambda did, own=own: _listed(did) or bool(own and own(did))

    @app.exception_handler(RevocationUnavailable)
    async def _no_answer(request: Request, exc: RevocationUnavailable) -> JSONResponse:
        logger.warning("%s; refusing", exc)
        return _refused("revocation_unavailable", 503)

    async def _revoked(did: str) -> Optional[bool]:
        """The DID's revocation state, or None when the registry cannot say.

        None is treated as a refusal by every caller: no live pass is issued or
        served while revocation cannot be checked.
        """
        text = revoked_list.text() if revoked_list else None
        found = refused_by(text, {"issuer": did})
        if found is not None:
            return None if found[0] == "revoked_list_unavailable" else True
        own = refused_by(text, *({"issuer": known.did} for known in signers))
        if own is not None:
            logger.error(
                "this vitals service is on its own revoked list (%s): it signs nothing", own[1]
            )
            return None
        try:
            return bool(await revocation.is_revoked(did))
        except RevocationUnavailable:
            logger.warning("revocation status unavailable; refusing")
            return None
        except Exception as e:  # noqa: BLE001 - an unexpected store error also refuses
            logger.warning("revocation check failed (%s); refusing", type(e).__name__)
            return None

    def _sign_live_pass(live_pass: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """The live pass signed by every approving vitals service this server holds a
        key for, or None when this server's own vitals service did not approve it."""
        issuers = live_pass.get("issuer")
        issuer_list = issuers if isinstance(issuers, list) else [issuers]
        if signer.did not in issuer_list:
            return None
        signed = live_pass
        for each in signers:
            if each.did in issuer_list:
                signed = sign_live_pass(signed, each, co_sign=True, post_quantum=post_quantum)
        return signed

    def _validate(body: Dict[str, Any]) -> Dict[str, Any]:
        # Runs on a worker thread: a key lookup or a large Merkle tree here
        # never holds up the event loop.
        return _normalize(coordinator.validate(body))

    def _sign_and_store(
        result: Dict[str, Any], did: str, session_id: str
    ) -> Optional[Dict[str, Any]]:
        live_pass = _sign_live_pass(result["livePass"])
        if live_pass is None:
            return None
        live_pass_store.put(did, session_id, live_pass, now=_coordinator_now(coordinator))
        result["livePass"] = live_pass
        return result

    async def _job_refusal(did: str, live_pass: Any = None) -> Optional[str]:
        """``job_stopped`` when ``did`` belongs to a job card the owner
        stopped at this vitals service's counter, or ``live_pass`` is a job
        pass for such a card (no live pass for it), the counter's reason when
        it cannot say, or None."""
        if counter is None:
            return None
        subject = live_pass.get("credentialSubject") if isinstance(live_pass, dict) else None
        card = subject.get("job") if isinstance(subject, dict) else None
        return await run_in_threadpool(counter.pass_refusal, did, card)

    @app.get("/healthz")
    async def healthz() -> Dict[str, Any]:
        answer: Dict[str, Any] = {"ok": True, "vitals": signer.get_did()}
        if getattr(coordinator, "quorum_members", None) or isinstance(coordinator, HeartbeatQuorum):
            # A quorum: an agent names all of these in its audience.
            answer["quorum"] = _names_to_use(coordinator, signer)
        max_missed = _coordinator_max_missed(coordinator)
        if max_missed is not None:
            # An agent sends at least this many earlier canary reveals.
            answer["max_missed"] = max_missed
        modes = {getattr(v, "session_lineage", None) for v in _vitals_of(coordinator)}
        modes.discard(None)
        if len(modes) == 1:
            answer["session_lineage"] = modes.pop()
        return answer

    @app.post("/heartbeat")
    async def heartbeat(request: Request) -> JSONResponse:
        if not _is_json(request):
            return _refused("content_type_must_be_application_json", 415)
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
            if name not in body:
                continue
            value = body[name]
            if not isinstance(value, str):
                return _refused(f"{name}_must_be_a_string")
            if len(value) > MAX_CANARY_LENGTH:
                return _refused(f"{name}_too_long")

        revoked = await _revoked(did)
        if revoked is None:
            return _refused("revocation_unavailable", 503)
        if revoked:
            return JSONResponse({"ok": False, "revoked": True}, status_code=403)

        # A refused heartbeat is an answer, with its reasons, as a 4xx: the
        # agent's HTTP client sees it as a failure and resends.
        result = await run_in_threadpool(_validate, body)
        if not result["ok"]:
            if _names_no_vitals(result):
                names = _names_to_use(coordinator, signer)
                result["help"] = (
                    "This vitals service takes only heartbeats that name it. Put this in the "
                    f"heartbeat's audience: {', '.join(names)}"
                )
            if _session_latch(coordinator, did, session_id) is not None:
                # The session latched (or already was): its live pass is no
                # longer current, so it is never served again.
                live_pass_store.delete(did, session_id)
            return JSONResponse(result, status_code=422)

        # Validation can take a while (a key fetch): check revocation again
        # right before signing, so a revocation made meanwhile still holds.
        revoked = await _revoked(did)
        if revoked is None:
            return _refused("revocation_unavailable", 503)
        if revoked:
            return JSONResponse({"ok": False, "revoked": True}, status_code=403)
        if _authority_revoked(result["livePass"]):
            return _refused("authority_revoked", 422)
        stopped = await _job_refusal(did, result.get("livePass"))
        if stopped is not None:
            live_pass_store.delete(did, session_id)
            if stopped == "job_paused":
                # Signed, so the agent beats again sooner on this word alone.
                from vouch.heartbeat._paused_note import sign_paused_note

                # Two signatures: in a worker thread, off the event loop.
                note = await run_in_threadpool(
                    sign_paused_note,
                    signer,
                    did,
                    session_id,
                    _coordinator_now(coordinator),
                    post_quantum=post_quantum,
                )
                return JSONResponse(
                    {"ok": False, "reasons": [stopped], "paused": note}, status_code=403
                )
            return _refused(stopped, 503 if stopped == "counter_unavailable" else 403)

        signed = await run_in_threadpool(_sign_and_store, result, did, session_id)
        if signed is None:
            refusal = dict(result, ok=False, livePass=None)
            refusal["reasons"] = ["this_vitals_did_not_approve"]
            return JSONResponse(refusal, status_code=422)
        return JSONResponse(signed, status_code=200)

    def _read_pass_request(asked: Any, now: str) -> Dict[str, Any]:
        """The job pass request, checked with the keys this service has for
        the agent it names."""
        from vouch.job._rules import rule

        member = _vitals_of(coordinator)[0]
        did = asked.get("agent") if isinstance(asked, dict) else None
        key, mldsa = member.keys_of(did) if isinstance(did, str) else (None, None)
        return rule(
            "job.passRequestVerify",
            request=asked,
            now=now,
            agentKey=None if key is None else encode_ed25519_public(raw_public_key(key)),
            agentMldsaKey=mldsa,
            requirePostQuantum=member.require_post_quantum,
        )

    def _no_count_token(request: Request) -> Optional[JSONResponse]:
        """The refusal when a counter route lacks the count token, or None."""
        if count_token is None:
            return None
        header = request.headers.get("authorization", "")
        scheme, _, presented = header.partition(" ")
        if scheme.lower() != "bearer" or not hmac.compare_digest(
            presented.encode("utf-8"), count_token.encode("utf-8")
        ):
            return _refused("unauthorized", 401)
        return None

    async def _counter_answer(request: Request, name: str) -> JSONResponse:
        """One counter route: the count token, a JSON body, and the counter's
        answer from a worker thread."""
        if counter is None:
            return _refused("counter_not_enabled", 404)
        refused = _no_count_token(request)
        if refused is not None:
            return refused
        if not _is_json(request):
            return _refused("content_type_must_be_application_json", 415)
        from vouch.servers.vitals.count import MAX_COUNT_BYTES, MAX_REPORT_BYTES

        limit = MAX_REPORT_BYTES if name == "report" else MAX_COUNT_BYTES
        raw, status = await _read_limited(request, limit)
        if status == 413:
            return _refused("body_too_large", 413)
        if status:
            return _refused("bad_content_length")
        try:
            body = await run_in_threadpool(_parse_json, raw)
        except (ValueError, RecursionError):
            return _refused("body_not_json")
        answer = counter.count if name == "count" else functools.partial(counter.answer, name)
        status, reply = await run_in_threadpool(answer, body)
        return JSONResponse(reply, status_code=status)

    @app.post("/count")
    async def count(request: Request) -> JSONResponse:
        # Counts one job card call for a guard on another server. The vitals
        # service checks the signed call again itself and signs its answer.
        return await _counter_answer(request, "count")

    @app.post("/still-allowed")
    async def still_allowed(request: Request) -> JSONResponse:
        # Whether a call's job card was stopped, asked right before the tool
        # runs. Signed like a count answer; nothing is counted.
        return await _counter_answer(request, "still_allowed")

    @app.post("/stop")
    async def stop(request: Request) -> JSONResponse:
        # The owner's signed stop of one card: every call under it is refused
        # from the next count on, at every guard.
        return await _counter_answer(request, "stop")

    @app.post("/requests")
    async def requests(request: Request) -> JSONResponse:
        # The open ask-first requests of one card, for its owner only (an
        # owner-signed read).
        return await _counter_answer(request, "requests")

    @app.post("/approve")
    async def approve(request: Request) -> JSONResponse:
        # The owner's signed yes to one request, kept here and used once.
        return await _counter_answer(request, "approve")

    @app.post("/pause")
    async def pause(request: Request) -> JSONResponse:
        # The owner's signed word pausing one agent of a job, with every
        # helper it made. The rest of the family keeps working.
        return await _counter_answer(request, "pause")

    @app.post("/resume")
    async def resume(request: Request) -> JSONResponse:
        # The owner's signed word letting one paused agent go on, once.
        return await _counter_answer(request, "resume")

    @app.post("/report")
    async def report(request: Request) -> JSONResponse:
        # A report of tries outside a job card, from a guard the card names
        # or from the agent itself. Every reported call is checked again.
        return await _counter_answer(request, "report")

    @app.get("/sessions/{did}/{session_id}")
    async def session_status(did: str, session_id: str) -> Dict[str, Any]:
        # Needs no credential, by design: it tells anyone who can reach the
        # vitals service whether this DID's session is live, lapsed or revoked.
        revoked = await _revoked(did)
        latch = _session_latch(coordinator, did, session_id)
        live_pass = live_pass_store.get(did, session_id, now=_coordinator_now(coordinator))
        stopped = await _job_refusal(did, live_pass)
        live = revoked is False and live_pass is not None and latch is None and stopped is None
        status: Dict[str, Any] = {
            "subject_did": did,
            "session_id": session_id,
            "has_active_live_pass": live and not _authority_revoked(live_pass),
            "lapsed": latch == LATCH_LAPSED,
            "canary_broken": latch == LATCH_BROKEN,
            "superseded": latch == LATCH_SUPERSEDED,
            "revoked": revoked,
        }
        if stopped is not None:
            status["job"] = stopped
        if revoked is None:
            status["error"] = "revocation_unavailable"
        return status

    @app.get("/live-passes/{did}/{session_id}")
    async def get_live_pass(did: str, session_id: str, request: Request) -> Response:
        now = _coordinator_now(coordinator)
        latch = _session_latch(coordinator, did, session_id)
        if latch is not None:
            live_pass_store.delete(did, session_id)
            return JSONResponse({"error": latch}, status_code=404)
        live_pass = live_pass_store.get(did, session_id, now=now)
        if live_pass is None:
            return JSONResponse({"error": "no_live_pass_for_session"}, status_code=404)
        revoked = await _revoked(did)
        if revoked is None:
            return JSONResponse({"error": "revocation_unavailable"}, status_code=503)
        if revoked:
            return JSONResponse({"error": "revoked"}, status_code=404)
        if _authority_revoked(live_pass):
            return JSONResponse({"error": "authority_revoked"}, status_code=404)
        stopped = await _job_refusal(did, live_pass)
        if stopped is not None:
            live_pass_store.delete(did, session_id)
            return JSONResponse({"error": stopped}, status_code=404)
        # Asking takes time: a live pass that ended meanwhile, or that a newer
        # one replaced, is not served. The store drops an ended one. A store
        # may hand back a copy, so the two are compared by value.
        now = _coordinator_now(coordinator)
        latest = live_pass_store.get(did, session_id, now=now)
        if latest is None or latest != live_pass or _valid_until(live_pass) <= now.timestamp():
            return JSONResponse({"error": "no_live_pass_for_session"}, status_code=404)
        etag = _etag(live_pass)
        if request.headers.get("if-none-match") == etag:
            return Response(status_code=304, headers={"ETag": etag})
        # Let caches hold the live pass briefly, never past its validUntil.
        max_age = max(0, min(30, int(_valid_until(live_pass) - now.timestamp())))
        return JSONResponse(
            live_pass,
            headers={
                "ETag": etag,
                "Cache-Control": f"public, max-age={max_age}, must-revalidate",
            },
        )

    @app.post("/job-pass")
    async def job_pass(request: Request) -> JSONResponse:
        # A job pass for an agent working under a card this vitals service
        # counts: its live session's pass, made short and bound to the
        # session key the agent signed for. It is never stored or served
        # again: the agent asks for a new one.
        if counter is None:
            return _refused("counter_not_enabled", 404)
        if not _is_json(request):
            return _refused("content_type_must_be_application_json", 415)
        raw, status = await _read_limited(request, MAX_JOB_PASS_REQUEST_BYTES)
        if status == 413:
            return _refused("body_too_large", 413)
        if status:
            return _refused("bad_content_length")
        try:
            body = await run_in_threadpool(_parse_json, raw)
        except (ValueError, RecursionError):
            return _refused("body_not_json")
        from vouch.job._rules import now_text, rule

        # {request, jobCard}: the agent's signed request, and the card it
        # works under, which must be one this vitals service counts, from an
        # owner it trusts. Another vitals service gives no job pass for it.
        if not isinstance(body, dict) or set(body) != {"request", "jobCard"}:
            return _refused("job_pass_request_invalid")
        now = _coordinator_now(coordinator)
        try:
            read = await run_in_threadpool(_read_pass_request, body["request"], now_text(now))
        except ValueError:
            return _refused("job_pass_request_invalid")
        if not read.get("ok"):
            problem = read.get("problem")
            return _refused(
                problem if problem in POST_QUANTUM_REASONS else "job_pass_request_invalid"
            )
        digest, elsewhere = await run_in_threadpool(counter._card_here, body["jobCard"])
        if elsewhere is not None:
            return JSONResponse(elsewhere[1], status_code=elsewhere[0])
        if digest != read["card"]:
            return _refused("job_pass_request_invalid")
        did, session_id = read["agent"], read["sessionId"]
        latch = _session_latch(coordinator, did, session_id)
        if latch is not None:
            return _refused(latch, 403)
        session_pass = live_pass_store.get(did, session_id, now=now)
        if session_pass is None:
            return _refused("no_live_pass_for_session", 403)
        revoked = await _revoked(did)
        if revoked is None:
            return _refused("revocation_unavailable", 503)
        if revoked:
            return _refused("revoked", 403)
        if _authority_revoked(session_pass):
            return _refused("authority_revoked", 403)
        card = read["card"]
        stopped = await _job_refusal(did, {"credentialSubject": {"job": card}})
        if stopped is not None:
            return _refused(stopped, 503 if stopped == "counter_unavailable" else 403)
        # The session key is the one the session's signed opening named: a
        # holder of the DID key alone cannot name another for that session.
        looked = getattr(coordinator, "job_session", None)
        if not callable(looked):
            return _refused("job_passes_not_supported", 503)
        opened, why = looked(did, session_id)
        if opened is None:
            return _refused(why, 409 if why == "job_session_key_conflict" else 403)
        if opened["sessionKey"] != read["sessionKey"] or opened.get("sessionMldsaKey") != read.get(
            "sessionMldsaKey"
        ):
            return _refused("job_session_key_not_opened", 403)
        wait = opened.get("waitFor")
        if (
            isinstance(wait, str)
            and live_pass_store.get(did, wait, now=now) is not None
            and _session_latch(coordinator, did, wait) is None
        ):
            # It follows a session that is still live, and showed no secret
            # of it: until that one is gone, it may be a copy of the key.
            return _refused("job_session_waits_for_its_predecessor", 409)
        subject = session_pass.get("credentialSubject") or {}
        left = int(_valid_until(session_pass) - now.timestamp())
        if left <= 0:
            return _refused("no_live_pass_for_session", 403)
        try:
            built = rule(
                "job.passBuild",
                vitals=signer.did,
                subject=did,
                sessionId=session_id,
                sessionKey=read["sessionKey"],
                sessionMldsaKey=read.get("sessionMldsaKey"),
                card=card,
                now=now_text(now),
                validSeconds=left,
                scope=subject.get("scope") or [],
                decayLambda=subject.get("decayLambda", 0.0),
                initialTrust=subject.get("initialTrust", 1.0),
                maxTtl=subject.get("maxTtl", left),
            )["livePass"]
        except (ValueError, KeyError):
            return _refused("job_pass_not_built", 503)
        signed = await run_in_threadpool(sign_live_pass, built, signer, post_quantum=post_quantum)
        return JSONResponse({"ok": True, "jobPass": signed})

    def _frozen_at() -> List[Any]:
        return [v for v in _vitals_of(coordinator) if hasattr(v, "unfreeze_job_passes")]

    def _freeze_proof(did: str) -> Optional[Any]:
        for one in _frozen_at():
            freezes = getattr(one, "job_freezes", None)
            proof = freezes.proof(did) if freezes is not None else None
            if proof is not None:
                return proof
        return None

    from vouch.replay import MemoryReplayStore

    unfreeze_replay = MemoryReplayStore()

    @app.get("/job-freezes/{did:path}")
    async def job_freeze(did: str, request: Request) -> JSONResponse:
        # Whether an agent's job passes are frozen, and the digest of what
        # froze it: the owner's unfreeze word names that digest. A counter
        # route: it needs the count token. The answer is signed for this one
        # read (``?nonce=``), as every other answer to the owner is, so an
        # old "not frozen" cannot be sent again.
        from vouch.heartbeat.job_freezes import proof_digest

        if counter is None:
            return _refused("counter_not_enabled", 404)
        refused = _no_count_token(request)
        if refused is not None:
            return refused
        nonce = request.query_params.get("nonce")
        if (
            not isinstance(did, str)
            or not did.startswith("did:")
            or len(did) > 512
            or not isinstance(nonce, str)
            or not 16 <= len(nonce) <= 64
            or not nonce.isascii()
            or not nonce.isalnum()
        ):
            return _refused("not_a_freeze_read")

        def _said() -> Tuple[int, Dict[str, Any]]:
            # In a worker thread: the freeze list waits while a freeze is
            # being written to disk, and the event loop must not.
            frozen = any(one.job_frozen(did) for one in _frozen_at())
            proof = _freeze_proof(did)
            said: Dict[str, Any] = {"did": did, "frozen": frozen}
            if proof is not None:
                said.update(proofKind=proof.get("kind"), proofDigest=proof_digest(proof))
            return counter._signed("freeze", {"did": did, "nonce": nonce}, said, None)

        status, reply = await run_in_threadpool(_said)
        return JSONResponse(reply, status_code=status)

    @app.post("/job-unfreeze")
    async def job_unfreeze(request: Request) -> JSONResponse:
        # The owner's signed word that lifts the job pass freeze of one agent:
        # ``{did, card, word}``. ``word`` is a credential signed for this
        # vitals service by the owner who issued ``card`` (action
        # ``unfreeze_job_passes``, resource ``agents/<did>/<proof digest>``),
        # and the agent must have called under that card here. One word lifts
        # one freeze, once.
        from vouch.guard import Call, Guard
        from vouch.heartbeat.job_freezes import UNFREEZE_ACTION, FreezeChanged, proof_digest

        if counter is None:
            return _refused("counter_not_enabled", 404)
        if not _is_json(request):
            return _refused("content_type_must_be_application_json", 415)
        raw, status = await _read_limited(request, MAX_UNFREEZE_BYTES)
        if status == 413:
            return _refused("body_too_large", 413)
        if status:
            return _refused("bad_content_length")
        try:
            body = await run_in_threadpool(_parse_json, raw)
        except (ValueError, RecursionError):
            return _refused("body_not_json")
        if not isinstance(body, dict) or set(body) != {"did", "card", "word"}:
            return _refused("not_an_unfreeze")
        did, card, word = body["did"], body["card"], body["word"]
        if not isinstance(did, str) or not did.startswith("did:") or len(did) > 512:
            return _refused("not_an_unfreeze")
        if not isinstance(word, dict):
            return _refused("not_an_unfreeze")

        def _checked() -> Tuple[Optional[JSONResponse], str, str]:
            # In a worker thread: the card check verifies a signature, and the
            # freeze list waits while a freeze is being written to disk. On
            # the event loop, either would hold up every other request.
            digest, refused = counter._card_here(card)
            if refused is not None:
                return JSONResponse(refused[1], status_code=refused[0]), "", ""
            # Only the owner of a card the agent called under may lift it.
            if digest not in counter._store.cards_of(did):
                return _refused("agent_not_in_this_job", 403), "", ""
            proof = _freeze_proof(did)
            if proof is None:
                return _refused("not_frozen", 409), "", ""
            named = proof_digest(proof)
            resource = f"agents/{did}/{named}"
            owner_rules = counter.owner_rules(card, signer.did)
            if owner_rules is None:
                return _refused("not_the_owners_word", 403), "", ""
            rules = owner_rules.allow(UNFREEZE_ACTION, resource=resource)
            used = any(
                getattr(one, "job_freezes", None) is not None
                and one.job_freezes.word_used(word.get("id"))
                for one in _frozen_at()
            )
            decision = Guard(rules, replay_store=unfreeze_replay, audit=False).check(
                word, Call(action=UNFREEZE_ACTION, resource=resource)
            )
            if used or not decision.allowed:
                return _refused("not_the_owners_word", 403), "", ""
            return None, digest, named

        refusal, digest, named = await run_in_threadpool(_checked)
        if refusal is not None:
            return refusal
        lifted = False
        try:
            for one in _frozen_at():
                done = await run_in_threadpool(one.unfreeze_job_passes, did, word, digest, named)
                lifted = done or lifted
        except FreezeChanged:
            # The freeze the word named was lifted and a new one came in
            # since the check: the word does not lift the new one.
            return _refused("freeze_changed", 409)
        except OSError:
            return _refused("unfreeze_not_saved", 503)
        status, reply = await run_in_threadpool(
            counter._signed, "unfreeze", body, {"answer": "unfrozen", "lifted": lifted}, None
        )
        return JSONResponse(reply, status_code=status)

    async def _revoke_allowed(
        request: Request, disabled: str = "revocation_not_enabled"
    ) -> Tuple[bool, int, str]:
        if revoke_token is None and revoke_authorizer is None:
            return False, 403, disabled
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
        if not _is_json(request):
            return JSONResponse({"error": "content_type_must_be_application_json"}, status_code=415)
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
        except RevocationNotSaved as e:
            # Enforced from now on, but lost at a restart: say so plainly.
            logger.warning("revocation enforced but not saved (%s)", e.cause)
            return JSONResponse(
                {
                    "error": "revoked_not_saved",
                    "revoked": True,
                    "saved": False,
                    "did": did,
                    "revoked_at": e.record.revoked_at,
                },
                status_code=503,
            )
        except Exception as e:  # noqa: BLE001 - the store could not record it
            logger.warning("revocation could not be recorded (%s)", type(e).__name__)
            return JSONResponse({"error": "revocation_unavailable"}, status_code=503)
        return JSONResponse(
            {"revoked": True, "did": did, "revoked_at": record.revoked_at}, status_code=200
        )

    @app.post("/reset")
    async def reset(request: Request) -> JSONResponse:
        """The operator's reset of one session: the only way to clear a lapse
        or a broken canary chain. The agent's next heartbeat for that session
        starts a fresh chain."""
        allowed, status, error = await _revoke_allowed(request, "reset_not_enabled")
        if not allowed:
            return JSONResponse({"error": error}, status_code=status)
        if not _is_json(request):
            return JSONResponse({"error": "content_type_must_be_application_json"}, status_code=415)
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
        if "unlisted_lapsed" in body:
            # Every lapsed session of an agent that is not listed, at once
            # (with --lapse-requires-reset). Listed agents are left alone.
            if body.get("unlisted_lapsed") is not True or len(body) != 1:
                return JSONResponse({"error": "unlisted_lapsed_must_be_true"}, status_code=400)
            cleared: List[Tuple[str, str]] = []
            for v in _vitals_of(coordinator):
                reset_all = getattr(v, "reset_unlisted_lapsed", None)
                if callable(reset_all):
                    cleared.extend(await run_in_threadpool(reset_all))
            for cleared_did, cleared_session in cleared:
                live_pass_store.delete(cleared_did, cleared_session)
            logger.warning("lapsed sessions of unlisted agents reset: %d", len(cleared))
            return JSONResponse({"reset": True, "unlisted_lapsed": len(cleared)}, status_code=200)
        did = body.get("did")
        session_id = body.get("session_id")
        if not isinstance(did, str) or not did or len(did) > MAX_DID_LENGTH:
            return JSONResponse({"error": "missing_did"}, status_code=400)
        if "new_key" in body:
            # A key rotation after a freeze: openings signed with the new key
            # start a new lineage; the frozen key stays frozen.
            new_key = body.get("new_key")
            if not isinstance(new_key, str) or not new_key or len(new_key) > 200:
                return JSONResponse({"error": "new_key_must_be_a_multikey"}, status_code=400)
            try:
                was_frozen = [
                    await run_in_threadpool(v.rotate_agent_key, did, new_key)
                    for v in _vitals_of(coordinator)
                ]
            except LineageError:
                # The new key is one the agent is frozen for: a reset never
                # unfreezes a copied key.
                return JSONResponse({"error": "new_key_is_frozen"}, status_code=400)
            except (HeartbeatError, AttributeError):
                return JSONResponse({"error": "new_key_must_be_a_multikey"}, status_code=400)
            logger.warning("agent key rotated by the operator: %s -> %s", did, new_key)
            return JSONResponse(
                {"reset": True, "did": did, "new_key": new_key, "was_frozen": any(was_frozen)},
                status_code=200,
            )
        if "authority_issuer" in body:
            # Drop the authority records kept for the agent (one issuer, or
            # every issuer with "*"). Logged: it lets an older state count.
            issuer = body.get("authority_issuer")
            if not isinstance(issuer, str) or not issuer or len(issuer) > MAX_DID_LENGTH:
                return JSONResponse({"error": "authority_issuer_must_be_a_did"}, status_code=400)
            dropped = 0
            for v in _vitals_of(coordinator):
                reset_authority = getattr(v, "reset_authority", None)
                if callable(reset_authority):
                    dropped += await run_in_threadpool(
                        reset_authority, did, None if issuer == "*" else issuer
                    )
            return JSONResponse(
                {"reset": True, "did": did, "authority_records_dropped": dropped},
                status_code=200,
            )
        if (
            not isinstance(session_id, str)
            or not session_id
            or len(session_id) > MAX_SESSION_ID_LENGTH
        ):
            return JSONResponse({"error": "missing_session_id"}, status_code=400)
        reset_session = getattr(coordinator, "reset_session", None)
        if not callable(reset_session):
            return JSONResponse({"error": "reset_not_supported"}, status_code=501)
        was_latched = await run_in_threadpool(reset_session, did, session_id)
        live_pass_store.delete(did, session_id)
        logger.info("session reset by the operator: %s %s", did, session_id)
        return JSONResponse(
            {"reset": True, "did": did, "session_id": session_id, "was_latched": bool(was_latched)},
            status_code=200,
        )

    refused_pushes = _ClientRateLimit(rate=5.0, burst=20)

    @app.post("/authority-state")
    async def authority_state(request: Request) -> JSONResponse:
        """Anyone may hand the vitals service a newer AuthorityState of an agent
        (8 KiB at most). It is kept only when it verifies under a trusted
        authority's key; a state that is not active then refuses the agent's
        live_passes. A state is always checked first: one that verifies is
        always taken, whoever else is sending. Only refused pushes count
        against a rate limit, per client (5 a second, 20 at once): past it,
        that client's refusals are answered 429."""
        client = request.client.host if request.client is not None else ""

        def refused(reason: str, status: int = 400) -> JSONResponse:
            if not refused_pushes.take(client):
                return _refused("rate_limited", 429)
            return _refused(reason, status)

        if not _is_json(request):
            return refused("content_type_must_be_application_json", 415)
        raw, status = await _read_limited(request, 2 * MAX_AUTHORITY_STATE_BYTES)
        if status == 413:
            return refused("body_too_large", 413)
        if status:
            return refused("bad_content_length")
        try:
            state = parse_authority_state_text(raw)
        except ValueError:
            return refused("body_not_json")
        if not isinstance(state, dict):
            return refused("body_not_object")
        answers = [
            await run_in_threadpool(v.push_authority_state, state)
            for v in _vitals_of(coordinator)
            if callable(getattr(v, "push_authority_state", None))
        ]
        kept = [reason for ok, reason in answers if ok]
        if kept:
            return JSONResponse({"ok": True, "kept": True}, status_code=200)
        reasons = sorted({reason for _, reason in answers}) or ["not_supported"]
        if not refused_pushes.take(client):
            return _refused("rate_limited", 429)
        return JSONResponse({"ok": False, "reasons": _bounded(reasons)}, status_code=422)

    @app.get("/equivocations/{did}")
    async def equivocations(did: str) -> Dict[str, Any]:
        """The equivocation proofs that froze an agent. They hold two signed
        heartbeats of the agent, published as they arrived."""
        proofs: List[Dict[str, Any]] = []
        for v in _vitals_of(coordinator):
            lineage = getattr(v, "lineage", None)
            for proof in lineage.equivocations(did) if lineage is not None else []:
                if proof not in proofs:
                    proofs.append(proof)
        return {"did": did, "equivocations": proofs}

    @app.get("/lineage/{did}")
    async def lineage_head(did: str) -> Dict[str, Any]:
        """The agent's chain head here, for an agent that lost its own
        lineage file (a cold start). It is this vitals service's word: an agent
        with its own file uses that."""
        heads = []
        for v in _vitals_of(coordinator):
            lineage = getattr(v, "lineage", None)
            head = lineage.head(did) if lineage is not None else None
            if head is not None:
                heads.append({"session": head["session"]})
        return {"did": did, "head": heads[0] if heads else None}

    if counter is not None:
        # The owner's family view: who made whom, what each used, who is
        # quiet, paused or stopped. Read-only.
        from vouch.servers.vitals.family import FamilyWatch, add_routes

        watch = getattr(counter, "family", None)
        if watch is None:
            watch = FamilyWatch(counter, coordinator=coordinator, revocation=revocation)
        add_routes(app, watch, count_token)

    # Expose the wiring for tests and embedding.
    app.state.family = getattr(counter, "family", None) if counter is not None else None
    app.state.coordinator = coordinator
    app.state.revocation = revocation
    app.state.counter = counter
    app.state.live_pass_store = live_pass_store
    return app


# ---------------------------------------------------------------------------
# `vouch vitals`: run one vitals service as a service
# ---------------------------------------------------------------------------

from vouch.servers.vitals.flags import (  # noqa: E402 - flags live apart so the CLI needs no FastAPI
    DEFAULT_VITALS_PORT,
    VITALS_COUNT_TOKEN_ENV,
    VITALS_DATA_DIR_ENV,
    VITALS_HOST_ENV,
    VITALS_PORT_ENV,
    VITALS_REVOKE_TOKEN_ENV,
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

# Sessions are forgotten once they go 10 intervals without an accepted
# heartbeat, and always after they would have lapsed
# (HeartbeatVitals.session_idle_seconds).
# The longest a live pass may last. Far longer ones overflow the date fields, and
# a live pass is meant to run out soon after the heartbeats stop.
_MAX_LIVE_PASS_SECONDS = 30 * 24 * 3600
_MAX_SESSIONS_PER_AGENT = 100
# On an open vitals service (heartbeat.vitalsService.acceptAnyDidKey) each did:key agent that is not
# listed may hold fewer: one throwaway key cannot take a large share.
_MAX_SESSIONS_PER_UNLISTED_AGENT = 10
# All agents together, live and latched (lapsed or chain broken). Only an open
# vitals service gets near it: listed agents are never refused by it. When it is
# reached, a new session takes the place of the oldest quiet session of an
# unlisted agent (never a latched one). A session with its cached live pass
# takes about 8.5 KB, so 20,000 sessions stay well inside 512 MiB.
#
# Latched sessions of unlisted agents take at most a quarter of it: when that
# share is full, the oldest unlisted latch is let go first, and each one is let
# go a day after it latched (vouch.heartbeat.vitals.MemoryHeartbeatStore). A listed
# agent's latch is kept until POST /reset. So letting sessions lapse cannot
# fill an open vitals service for good. (With --lapse-requires-reset a lapse holds
# until POST /reset all the same: the vitals service judges a session by the clock
# and its lineage file, not by what this store still holds.) Anyone who makes enough did:keys and keeps
# their sessions busy can still crowd out other unlisted agents while they keep
# at it. Its listed agents are never locked out. Name your agents with --agent
# wherever you can.
_MAX_SESSIONS = 20_000


class VitalsSetupError(ValueError):
    """The vitals service settings cannot work."""


# The revocation file is read whole at start; a larger one is refused.
_MAX_REVOCATION_FILE_BYTES = 64 * 1024 * 1024
REVOCATION_FILE_NAME = "revocations.json"
# Chain heads, freezes with their proofs, and authority records: a journal,
# fsynced before the vitals service answers.
LINEAGE_FILE_NAME = "lineage.jsonl"


class RevocationNotSaved(Exception):
    """A revocation is enforced in memory but could not be written to the
    revocation file, so a restart would lose it."""

    def __init__(self, record: RevocationRecord, cause: str) -> None:
        super().__init__(f"revoked {record.did} but could not save it: {cause}")
        self.record = record
        self.cause = cause


def _owner_problem(info: os.stat_result) -> Optional[str]:
    """Why a file or folder other users could change is not safe to trust,
    or None. Windows keeps no POSIX owner or mode bits, so it is not checked
    there."""
    geteuid = getattr(os, "geteuid", None)
    if geteuid is None:  # pragma: no cover - Windows
        return None
    if info.st_uid != geteuid():
        return "it belongs to another user"
    if stat.S_IMODE(info.st_mode) & 0o022:
        return f"other users can change it (mode {oct(stat.S_IMODE(info.st_mode))})"
    return None


@contextlib.contextmanager
def _file_lock(path: str, timeout: float = 10.0) -> Iterator[None]:
    """Hold an exclusive lock on `path` (made if missing) while writing, so
    two writers of one revocation file take turns."""
    from vouch.keys import _try_lock, _unlock

    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        deadline = time.monotonic() + timeout
        while True:
            try:
                _try_lock(fd)
                break
            except OSError:
                if time.monotonic() > deadline:
                    raise OSError(f"{path} stayed locked by another writer") from None
                time.sleep(0.02)
        try:
            yield
        finally:
            _unlock(fd)
    finally:
        os.close(fd)


class _FileRevocationStore(MemoryRevocationStore):
    """Revocations kept in memory and in one JSON file, so a restart keeps them.

    The file is read when the vitals service starts; a file that cannot be read
    stops the start rather than being passed over. Every change rewrites it
    whole, under a file lock: first the file is read again and any revocation
    in it this store does not hold yet is kept (and enforced from then on),
    then everything goes into a new file (mode 0600) in the same folder,
    flushed to disk, and renamed over the old one, so a crash leaves the old
    list or the new one, never half a file. A revocation is enforced in
    memory first, so it holds even when the file cannot be written (the
    caller then gets RevocationNotSaved to act on).

    One file serves one vitals service: replicas do not share it, and
    `vouch vitals` refuses to start on a data directory another one holds.
    """

    def __init__(self, path: str) -> None:
        super().__init__()
        self._path = path
        self._file_lock = threading.Lock()
        # DIDs this store reinstated, so a re-read never brings them back.
        self._removed: Set[str] = set()
        self._load()

    @property
    def path(self) -> str:
        return self._path

    def _read(self) -> List[RevocationRecord]:
        """The records in the file (none when there is no file).

        Raises:
          ValueError: the file cannot be read or is not a revocation list.
        """
        try:
            info = os.lstat(self._path)
        except FileNotFoundError:
            return []
        except OSError as e:
            raise ValueError(_short(e)) from None
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("it is not a regular file")
        if info.st_size > _MAX_REVOCATION_FILE_BYTES:
            raise ValueError("it is too large")
        owner = _owner_problem(info)
        if owner is not None:
            raise ValueError(owner)
        try:
            with open(self._path, "rb") as f:
                data = _parse_json(f.read())
            if not isinstance(data, dict) or not isinstance(data.get("revocations"), list):
                raise ValueError("it has no revocations list")
            return [RevocationRecord.from_dict(item) for item in data["revocations"]]
        except (OSError, ValueError, RecursionError) as e:
            raise ValueError(_short(e)) from None

    def _load(self) -> None:
        try:
            records = self._read()
        except ValueError as e:
            text = str(e)
            if text.startswith(("other users can change it", "it belongs to another user")):
                advice = "Make it yours and private (chmod 600), or move it away"
            else:
                advice = "Restore it from a backup, or move it away to start with no revocations"
            raise VitalsSetupError(
                f"cannot read the revocation file {self._path}: {text}. {advice}"
            ) from None
        with self._lock:
            for record in records:
                self._revocations[record.did] = record

    def _merge_file(self) -> None:
        """Keep every revocation the file holds that this store does not."""
        on_disk = self._read()
        with self._lock:
            for record in on_disk:
                if record.did not in self._revocations and record.did not in self._removed:
                    self._revocations[record.did] = record

    def _save(self) -> None:
        with self._file_lock, _file_lock(self._path + ".lock"):
            self._merge_file()
            records = sorted(self.list_revocations_sync(), key=lambda r: r.did)
            body = json.dumps(
                {"version": 1, "revocations": [r.to_dict() for r in records]},
                indent=1,
                sort_keys=True,
            ).encode("utf-8")
            folder = os.path.dirname(self._path) or "."
            temporary = f"{self._path}.{os.getpid()}.{threading.get_ident()}.tmp"
            fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                with os.fdopen(fd, "wb") as f:
                    f.write(body)
                    f.flush()
                    os.fsync(f.fileno())
                os.chmod(temporary, 0o600)
                os.replace(temporary, self._path)
            except BaseException:
                with contextlib.suppress(OSError):
                    os.unlink(temporary)
                raise
            _fsync_dir(folder)

    async def add_revocation(self, record: RevocationRecord) -> None:
        with self._lock:
            self._removed.discard(record.did)
        await super().add_revocation(record)
        try:
            self._save()
        except Exception as e:  # noqa: BLE001 - enforced, but not kept
            raise RevocationNotSaved(record, type(e).__name__) from e

    async def remove_revocation(self, did: str) -> bool:
        removed = await super().remove_revocation(did)
        with self._lock:
            self._removed.add(did)
        if removed:
            self._save()
        return removed


def _default_data_dir() -> str:
    """Next to the keystore: ~/.vouch/vitals (in the container, /data/.vouch)."""
    from vouch.keys import KeyManager

    return os.path.join(os.path.dirname(path_as_found(KeyManager().key_dir)), "vitals")


# The data directories this process holds, each with its locks open for as
# long as the process runs. The operating system lets go of a lock when its
# holder exits, so a stopped vitals service never leaves its folder locked.
DATA_DIR_LOCK_NAME = ".vitals.lock"
_HELD_DATA_DIRS: Dict[str, List[int]] = {}
_HELD_DATA_DIRS_LOCK = threading.Lock()

# The lock file holds a newline, then "pid:" and the holder's pid. Byte 0 is
# the locked byte on Windows, which another process cannot read, so the pid
# is read from byte 1. A 5.0.0 service wrote its bare pid from byte 0: that
# reads without the "pid:" mark, so its pid is left out, never guessed.
_PID_MARK = "pid:"


def _lock_is_held_elsewhere(exc: OSError) -> bool:
    """True when a lock attempt failed only because another process holds the
    lock: EWOULDBLOCK or EAGAIN from flock (EACCES or EDEADLOCK from
    msvcrt.locking on Windows). Any other error is the file system's own."""
    if os.name == "nt":  # pragma: no cover - exercised on Windows only
        busy = {errno.EACCES, getattr(errno, "EDEADLOCK", errno.EACCES)}
    else:
        busy = {errno.EWOULDBLOCK, errno.EAGAIN}
    return exc.errno in busy


def _lock_holder_pid(path: str) -> Optional[int]:
    """The pid the lock holder wrote into the lock file, or None when there is
    none that can be read for sure."""
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return None
    try:
        os.lseek(fd, 1, os.SEEK_SET)
        text = os.read(fd, 32).decode("ascii", "replace").strip()
    except OSError:
        return None
    finally:
        os.close(fd)
    if not text.startswith(_PID_MARK):
        return None
    digits = text[len(_PID_MARK) :]
    return int(digits) if digits.isdigit() else None


def _in_use_message(data_dir: str, pid: Optional[int]) -> str:
    """The refusal when another vitals service holds `data_dir`. Its pid is
    the number its own computer or container gave it, so pid 1 (the first
    program in a container) tells nothing and is left out."""
    holder = f" (pid {pid} on its computer or in its container)" if pid and pid > 1 else ""
    return (
        f"another vitals service{holder} already uses {data_dir}. Stop it, or choose "
        "another --data-dir: two services on one folder would overwrite each other's records"
    )


def _lock_file_is_held(path: str) -> bool:
    """True when some process holds the lock on the vitals lock file. Looks
    without writing: a missing file is not held, and a lock taken here to
    look is let go at once."""
    from vouch.keys import _try_lock, _unlock

    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return False
    try:
        _try_lock(fd)
    except OSError as e:
        return _lock_is_held_elsewhere(e)
    else:
        _unlock(fd)
        return False
    finally:
        os.close(fd)


def _held_by_other_message(data_dir: str) -> str:
    """The refusal when the folder is held but not by a vitals service's own
    lock file: a command changing a file in it, such as ``vouch policy``, or
    a vitals service whose lock file was deleted."""
    return (
        f"another program keeps the data directory {data_dir} locked: a command changing "
        "a file in it, or a vitals service whose lock file was deleted. Try again when it is "
        "done, or choose another --data-dir"
    )


def _check_policy_outside(data_dir: str, files: List[Optional[str]]) -> None:
    """Refuse a policy file (or its revoked list) kept in the data directory
    itself. ``vouch policy`` and ``vouch revoke`` lock the folder of the file
    they change, and the vitals service holds its data directory the same
    way for as long as it runs, so every such change would wait and fail."""
    real = os.path.realpath(data_dir)
    for file in files:
        if file and os.path.dirname(os.path.realpath(file)) == real:
            raise VitalsSetupError(
                f"{file} is in the data directory {data_dir}. Keep the policy and its revoked "
                "list in another folder: the vitals service holds its data directory while it "
                "runs, so `vouch policy` and `vouch revoke` could not change them"
            )


def _hold_data_dir(data_dir: str) -> None:
    """Take the data directory for this process, or refuse when another
    process (another vitals service) holds it. Taking it again in this process is
    a no-op: revocations written from one process are merged, never lost.

    The locks are exclusive and non-blocking, taken before anything else is
    written in the folder. On Linux and macOS the folder itself is locked
    (flock), so deleting the lock file cannot let a second service in. The
    lock file is locked too, which is what a 5.0.0 service checks, and on
    Windows (msvcrt.locking) it is the lock: Windows does not let a file that
    is open be deleted. The operating system lets go of every lock when the
    holder exits, even on a crash, so a lock file left on disk never blocks a
    fresh start. Only a local disk keeps such a lock reliably: keep the data
    directory on a local disk, never on a network share. A file system that
    cannot lock at all is refused with its own error, never reported as "in
    use"."""
    from vouch.keys import _try_lock

    real = os.path.realpath(data_dir)
    path = os.path.join(real, DATA_DIR_LOCK_NAME)

    def take(fd: int, folder: bool = False) -> None:
        try:
            _try_lock(fd)
        except OSError as e:
            for held in fds:
                os.close(held)
            if not _lock_is_held_elsewhere(e):
                raise VitalsSetupError(
                    f"cannot lock the data directory {data_dir} ({_short(e)}): the file "
                    "system may not support file locks. Keep the data directory on a local disk"
                ) from None
            if folder and not _lock_file_is_held(path):
                raise VitalsSetupError(_held_by_other_message(data_dir)) from None
            raise VitalsSetupError(_in_use_message(data_dir, _lock_holder_pid(path))) from None

    with _HELD_DATA_DIRS_LOCK:
        if real in _HELD_DATA_DIRS:
            return
        fds: List[int] = []
        if os.name != "nt":
            try:
                fds.append(os.open(real, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)))
            except OSError as e:
                raise VitalsSetupError(
                    f"cannot use the data directory {data_dir}: {_short(e)}"
                ) from None
            take(fds[-1], folder=True)
        try:
            fds.append(os.open(path, os.O_RDWR | os.O_CREAT, 0o600))
        except OSError as e:
            for held in fds:
                os.close(held)
            raise VitalsSetupError(
                f"cannot write to the data directory {data_dir} ({_short(e)}): revocations "
                "could not be kept across a restart"
            ) from None
        take(fds[-1])
        try:
            os.ftruncate(fds[-1], 0)
            os.lseek(fds[-1], 0, os.SEEK_SET)
            os.write(fds[-1], f"\n{_PID_MARK}{os.getpid()}\n".encode("ascii"))
        except OSError:
            pass  # the pid is only a hint for the operator
        _HELD_DATA_DIRS[real] = fds


def _check_data_dir(data_dir: str) -> None:
    """Refuse a data directory that is not safe or not usable: one that is
    not a folder, belongs to another user, or that other users can change
    (they could swap the revocation file). Nothing is written here.

    The owner and permission checks run on POSIX systems only: Windows keeps
    no POSIX owner or mode bits, so there the folder's access rules are the
    operator's to set."""
    try:
        info = os.stat(data_dir)
    except OSError as e:
        raise VitalsSetupError(f"cannot use the data directory {data_dir}: {_short(e)}") from None
    if not stat.S_ISDIR(info.st_mode):
        raise VitalsSetupError(f"the data directory {data_dir} is not a directory")
    problem = _owner_problem(info)
    if problem is not None:
        raise VitalsSetupError(
            f"cannot use the data directory {data_dir}: {problem}. Use a folder of your own "
            "that only you can change (chmod 700)"
        )


def _check_data_dir_writable(data_dir: str) -> None:
    """Refuse a data directory this process cannot write to: a revocation
    would then be lost at the next restart. Runs once the folder is held."""
    probe = os.path.join(data_dir, f".write-probe.{os.getpid()}.{threading.get_ident()}")
    try:
        fd = os.open(probe, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, b"probe")
            os.fsync(fd)
        finally:
            os.close(fd)
            os.unlink(probe)
    except OSError as e:
        raise VitalsSetupError(
            f"cannot write to the data directory {data_dir} ({_short(e)}): revocations "
            "could not be kept across a restart"
        ) from None


def _revocation_registry(data_dir: str) -> Tuple[RevocationRegistry, str]:
    """A local-only registry kept in `data_dir`, made (mode 0700) if missing.
    The folder is checked and held for this process first: a second vitals
    service on the same folder is refused before it writes anything there."""
    try:
        # Each new folder flushed in the one above, so a power cut cannot
        # take the folder, and the revocations in it, away.
        make_folders(os.path.abspath(data_dir))
    except OSError as e:
        raise VitalsSetupError(f"cannot use the data directory {data_dir}: {_short(e)}") from None
    if not os.path.isdir(data_dir):
        raise VitalsSetupError(f"the data directory {data_dir} is not a directory")
    _check_data_dir(data_dir)
    _hold_data_dir(data_dir)
    _check_data_dir_writable(data_dir)
    store = _FileRevocationStore(os.path.join(data_dir, REVOCATION_FILE_NAME))
    return RevocationRegistry(local_store=store, check_remote=False), store.path


class _KeyFetchError(Exception):
    """A DID document could not be fetched or read."""


def _lookup_within(url: str, timeout: float) -> List[str]:
    """Check the URL (https, public addresses only) and return the checked
    addresses, from one DNS lookup given at most `timeout` seconds."""
    from vouch.net import ssrf

    return ssrf._lookup_within(url, timeout)


def _bounded_get(
    url: str,
    *,
    deadline: float,
    max_bytes: int,
    connection: Optional[Callable[[str, int, str, float], Any]] = None,
) -> bytes:
    """GET `url` with vouch.net.ssrf's bounded fetch and return the body: one
    deadline for all of it (DNS lookup, connecting, TLS handshake, reading),
    a byte cap over everything received, the connection pinned to a checked
    address (each one tried in turn), and no redirects.

    `connection(host, port, ip, timeout)` replaces the HTTPS connection, for
    tests; the DNS lookup is `_lookup_within`.

    Raises:
      _KeyFetchError: any failure, including an unsafe URL.
    """
    from vouch.net import ssrf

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
    size cap. Returns a vouch.did.web.DIDDocument.

    Raises:
      _KeyFetchError: it could not be fetched or is not a DID document.
    """
    from vouch.did.web import DIDDocument, did_web_to_url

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


def _keys_from_document(did: str, document: Any) -> Any:
    """The agent's keys from its DID document: its #key-1, and beside it the
    ML-DSA key the document lists, as a pin. None when it has no #key-1."""
    from vouch.crypto.record_proofs import signer_keys

    key = _key_from_document(did, document)
    if key is None:
        return None
    _, mldsa = signer_keys(document, None, did)
    return key if mldsa is None else {"ed25519": key, "mldsa": mldsa}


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
        self._good: Dict[str, Tuple[float, Any]] = {}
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

    def _wait(self, did: str, done: threading.Event) -> Any:
        try:
            done.wait(_KEY_WAIT_SECONDS)
        finally:
            with self._lock:
                self._waiting.discard(did)
                good = self._good.get(did)
        return good[1] if good is not None else None

    def __call__(self, did: str) -> Any:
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
                    "vouch vitals: cannot start fetching the DID document of %s (%s); %s",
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
                    "vouch vitals: cannot fetch the DID document of %s (%s); %s",
                    did,
                    _short(e),
                    "keeping its last good key"
                    if kept
                    else f"trying again in {_KEY_RETRY_SECONDS:g} s",
                )
                return
            key = _keys_from_document(did, document)
            with self._lock:
                if key is None:
                    # The controller took the key out of its document: stop using it.
                    self._good.pop(did, None)
                    self._failed_at[did] = self._clock()
                else:
                    self._good[did] = (self._clock(), key)
                    self._failed_at.pop(did, None)
            if key is None:
                logger.warning("vouch vitals: the DID document of %s has no #key-1", did)
        finally:
            with self._lock:
                self._inflight.pop(did, None)
            done.set()


# A new session over a cap: the heartbeat module's SessionLimitError, which
# HeartbeatVitals turns into a refusal.
_SessionLimitError = SessionLimitError


class _SessionStore(MemoryHeartbeatStore):
    """Vitals service session state that is forgotten after a while and capped.

    vouch.heartbeat.vitals.MemoryHeartbeatStore with the vitals service's settings: a live
    session is dropped once `idle_seconds` pass since its last accepted
    heartbeat; a lapsed or broken one of a listed agent is kept until POST
    /reset, and one of an unlisted agent for at most a day, in a quarter of
    the total room (the oldest goes first when it is full). Each agent may
    hold `max_per_agent` sessions (`max_per_other_agent` for an agent not in
    `exempt`, on an open vitals service), and all agents together `max_total`; a
    heartbeat that would open one more first takes the place of the oldest
    session of an unlisted agent quiet for `evict_idle_seconds`, else it is
    refused. Agents named in `exempt` (the accepted list) count toward the
    total but are never refused by it, so a crowd of other agents cannot lock
    them out.

    Session keys are JSON arrays [subject_did, session_id] (see
    `vouch.heartbeat.vitals.session_key`), so the agent is read back from the key.
    `on_drop(subject_did, session_id)` runs for every session dropped, so
    whatever else is kept per session (its cached live pass) goes with it.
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
        max_per_other_agent: Optional[int] = None,
        evict_idle_seconds: Optional[float] = None,
    ) -> None:
        def dropped(key: str) -> None:
            if on_drop is None:
                return
            try:
                did, session_id = json.loads(key)
            except (ValueError, TypeError):
                return
            on_drop(did, session_id)

        super().__init__(
            idle_seconds=idle_seconds,
            max_sessions=max_total,
            max_sessions_per_agent=max_per_agent,
            clock=clock,
            exempt=exempt,
            on_drop=dropped,
            max_sessions_per_other_agent=max_per_other_agent,
            evict_idle_seconds=evict_idle_seconds,
        )


class _AcceptedAgents(HeartbeatVitals):
    """A HeartbeatVitals that only takes heartbeats from the accepted agents:
    the listed DIDs, and any did:key agent when `accept_any_did_key` is set."""

    accepted: Tuple[str, ...] = ()
    accept_any_did_key: bool = False

    def validate(self, request: Dict[str, Any]) -> Any:
        subject = request.get("subject_did") if isinstance(request, dict) else None
        listed = subject in self.accepted
        any_did_key = (
            self.accept_any_did_key and isinstance(subject, str) and subject.startswith("did:key:")
        )
        if not (listed or any_did_key):
            return HeartbeatValidationResult(ok=False, reasons=["agent_not_accepted"])
        # Session caps and forgotten agents' epochs are handled by the base
        # vitals service (SessionLimitError becomes a refusal).
        result = super().validate(request)
        renew = getattr(self.key_resolver, "renew", None)
        stale = result.reasons in (["signature_invalid"], ["mldsa_key_missing"])
        if listed and stale and renew and renew(subject):
            # The agent rotated its key, or added one: check once more with the new one.
            # The first check stopped at the signature, so nothing changed.
            result = super().validate(request)
        return result


@contextlib.contextmanager
def _keystore_lock(key_dir: str, timeout: float = 10.0) -> Iterator[None]:
    """Hold a keystore-wide lock, so two vitals services starting at once on one
    keystore cannot both make an identity. The operating system releases it
    when the holder exits."""
    from vouch.keys import _try_lock, _unlock

    fd = os.open(os.path.join(key_dir, ".create.lock"), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        deadline = time.monotonic() + timeout
        while True:
            try:
                _try_lock(fd)
                break
            except OSError:
                if time.monotonic() > deadline:
                    raise VitalsSetupError(
                        "another vouch vitals is making an identity in this keystore; try again"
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
    from vouch.keys import generate_identity
    from vouch.crypto.multikey import encode_ed25519_public

    identity = generate_identity()
    x = json.loads(identity.public_key_jwk)["x"]
    raw = base64.urlsafe_b64decode(x + "=" * (-len(x) % 4))
    identity.did = "did:key:" + encode_ed25519_public(raw)
    return identity


def _keystore_files(key_dir: str) -> List[str]:
    """The keystore's *.json entries that are regular files. Anything else (a
    directory, a link, a FIFO) is not an identity, so it is passed over, by
    the same rule as KeyManager.list_identities. A link to a file is named
    when no identity is found beside it (KeyManager.file_problem)."""
    import stat

    files = []
    for path in sorted(glob.glob(os.path.join(glob.escape(key_dir), "*.json"))):
        try:
            if stat.S_ISREG(os.lstat(path).st_mode):
                files.append(path)
        except OSError:  # gone since the listing
            continue
    return files


def _create_if_empty(km: Any, passphrase: Optional[str], plain: bool = False) -> Optional[str]:
    """Make a did:key identity when the keystore holds no identity file at
    all. Returns the new DID, or None when the keystore was not empty.

    The lock: ``passphrase`` when one is given; none at all with ``plain``
    (--no-passphrase); else the OS vault. With no vault either, nothing is
    saved and the refusal names the flag and the variable to set."""
    from vouch.keys.vault import NoVaultError

    if _keystore_files(km.key_dir) or km.file_problem():
        return None
    with _keystore_lock(km.key_dir):
        if _keystore_files(km.key_dir):
            return None
        identity = _new_did_key_identity()
        try:
            km.create_identity(identity, passphrase, plain=plain and not passphrase)
        except NoVaultError as e:
            said = f" that it can use ({e.reason})" if e.reason else ""
            raise VitalsSetupError(
                _NO_VAULT_MESSAGE.format(key_dir=km.key_dir, said=said)
            ) from None
        return identity.did


_NO_VAULT_MESSAGE = (
    "no identity was made: this computer has no OS vault for the key's lock{said}, and "
    "VOUCH_KEY_PASSPHRASE is not set. Start it with --create-identity --no-passphrase to keep "
    "the key in {key_dir} with no lock (keep that folder on a volume only this service can "
    "read), set VOUCH_KEY_PASSPHRASE to lock it with a passphrase, or pass --key <file>"
)


def _check_keystore_files(key_dir: str) -> None:
    """Refuse a keystore holding an identity file that cannot be read, rather
    than quietly looking past it."""
    from vouch.keys import IdentityError, _is_locked_data, _read_json_file

    for path in _keystore_files(key_dir):
        try:
            data = _read_json_file(path)
            _is_locked_data(data)
            if not isinstance(data.get("id"), str) or not data["id"]:
                raise IdentityError("identity file is damaged: it names no DID")
        except (OSError, IdentityError) as e:
            raise VitalsSetupError(
                f"cannot use the keystore: {path}: {e}. Restore the file from a backup, or "
                f"move it out of {key_dir} if it is not an identity. --create-identity makes "
                "a new identity only when the keystore is empty"
            ) from None


_NO_KEY_MESSAGE = (
    "no signing key found in the keystore: start with --create-identity to make a vitals service "
    "identity there and keep it, or pass --key <file>. For a local trial, "
    "--dev --did did:web:localhost uses a throwaway key (--dev needs --did)"
)


def _vitals_identity(args: Any) -> Tuple[Any, Optional[str]]:
    """The vitals service's own identity, and the DID of an identity made
    just now (None when none was made)."""
    from vouch.keys import KeyManager, passphrase_from_env
    from vouch.servers.common import (
        DID_ENV,
        PASSPHRASE_ENV,
        PRIVATE_KEY_ENV,
        SEED_ENV,
        resolve_identity,
    )
    from vouch.servers.common import SetupError

    env_key = bool((os.environ.get("VOUCH_KEY") or "").strip())
    passphrase = passphrase_from_env()
    created: Optional[str] = None
    if not (args.key or args.dev or env_key):
        km = KeyManager()
        chosen = args.did or os.environ.get(DID_ENV) or None
        if args.create_identity and not chosen:
            created = _create_if_empty(km, passphrase, bool(getattr(args, "no_passphrase", False)))
        if not chosen:
            _check_keystore_files(km.key_dir)
            stored = sorted({entry["did"] for entry in km.list_identities()})
            if not stored:
                from vouch.keys import with_key_advice

                problem = km.file_problem()
                raise VitalsSetupError(with_key_advice(problem) if problem else _NO_KEY_MESSAGE)
            chosen = stored[0] if len(stored) == 1 else None
        if chosen and not passphrase and km.is_locked(chosen):
            raise VitalsSetupError(
                f"the identity for {chosen} is locked with a passphrase, and vouch vitals "
                f"never asks for one: set {PASSPHRASE_ENV} when you start it"
            )
    try:
        resolved = resolve_identity(
            did=args.did, key_path=args.key, dev=args.dev, ask_passphrase=None
        )
    except SetupError as e:
        message = str(e)
        if args.key and "locked with a passphrase" in message:
            message = (
                "the key file is locked with a passphrase. Put it in the keystore and start "
                f"vouch vitals with --did <its DID> and {PASSPHRASE_ENV} set"
            )
        raise VitalsSetupError(message) from None
    return resolved, created


def _accepts_text(agents: Any, any_did_key: bool) -> str:
    parts = list(agents)
    if any_did_key:
        parts.append("any did:key agent")
    return ", ".join(parts)


_DID_WEB_HOST = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?(?::[0-9]{1,5})?", re.ASCII)


def _check_agent(agent: str) -> None:
    """Refuse an --agent value the vitals service could not use safely."""
    if not agent.startswith(("did:key:", "did:web:")):
        raise VitalsSetupError(f"--agent {agent}: only did:key and did:web agents")
    if len(agent) > MAX_DID_LENGTH:
        raise VitalsSetupError(f"--agent: a DID may be at most {MAX_DID_LENGTH} characters")
    if agent.startswith("did:web:"):
        host = urllib.parse.unquote(agent[len("did:web:") :].split(":", 1)[0])
        if not host.isascii():
            # Python reads international names by the older IDNA 2003 rules,
            # which can turn one name into another (fa%C3%9F.de into fass.de).
            raise VitalsSetupError(
                f"--agent {agent}: the host {host!r} is not plain ASCII. Write an "
                "international domain name in its punycode form (xn--...)"
            )
        if not _DID_WEB_HOST.fullmatch(host):
            raise VitalsSetupError(f"--agent {agent}: {host!r} is not a host name")
    if not re.fullmatch(r"[!-~]+", agent):
        raise VitalsSetupError(f"--agent {agent!r}: a DID is printable ASCII with no spaces")


def _trusted_authorities(entries: Sequence[str]) -> Dict[str, Optional[str]]:
    """--trusted-authority values (DID=KEY, or a did:key DID alone) as
    {DID: key or None (a did:key's own key)}."""
    from vouch.status.authority import trusted_authority_keys

    out: Dict[str, Optional[str]] = {}
    for entry in entries:
        did, _, key = entry.strip().partition("=")
        if not did.startswith("did:") or len(did) > MAX_DID_LENGTH:
            raise VitalsSetupError(f"--trusted-authority {entry!r}: give DID=KEY")
        if not key and not did.startswith("did:key:"):
            raise VitalsSetupError(
                f"--trusted-authority {did}: name its key as DID=KEY (only a did:key "
                "carries its own)"
            )
        out[did] = key or None
    if not out:
        # No --trusted-authority given: the vitals service takes no states.
        return out
    try:
        trusted_authority_keys(out)
    except ValueError as e:
        raise VitalsSetupError(f"--trusted-authority: {e}") from None
    return out


def _mldsa_key_of(signer: Any) -> Optional[str]:
    """The signer's ML-DSA public key, or None when it holds none."""
    try:
        return signer.public_key_mldsa_multikey()
    except ValueError:
        return None


def _mldsa_entries(entries: Sequence[str]) -> Dict[str, str]:
    """The --mldsa-key values, DID=KEY, as ``{DID: KEY}``."""
    out: Dict[str, str] = {}
    for entry in entries:
        did, sep, key = entry.strip().partition("=")
        if not sep or not did.startswith("did:") or not key:
            raise VitalsSetupError(
                f"--mldsa-key {entry!r}: give DID=KEY, the DID of an agent or an owner and the "
                "ML-DSA key that `vouch whoami --mldsa-key` prints for it"
            )
        if out.setdefault(did, key) != key:
            raise VitalsSetupError(
                f"--mldsa-key names {did} twice, with two different keys (a key the policy pins "
                "in trust.keys counts as one)"
            )
    return out


def _pinned_agents(
    entries: Sequence[str], trusted: Any, agents: Sequence[str], any_did_key: bool
) -> Dict[str, Dict[str, str]]:
    """The --mldsa-key values as the agents' pins. A DID that is no accepted
    agent and no owner is a mistake, so it stops the start."""
    out: Dict[str, Dict[str, str]] = {}
    for did, key in _mldsa_entries(entries).items():
        if did in agents or (any_did_key and did.startswith("did:key:")):
            out[did] = {"mldsa": key}
        elif did not in trusted:
            raise VitalsSetupError(
                f"--mldsa-key {did}: this is no agent this service takes (--agent) and no "
                "owner it trusts (--trusted-authority)"
            )
    return out


def _owner_keys(
    entries: Sequence[str], trusted: Mapping[str, Optional[str]]
) -> Dict[str, Dict[str, str]]:
    """The --mldsa-key values (DID=KEY) of the owners, as the counter's pins:
    each owner's Ed25519 key from its --trusted-authority, and the ML-DSA key
    given here. The values for agents are left to :func:`_pinned_agents`.

    Raises:
      VitalsSetupError: a value is not DID=KEY, or names one DID twice.
    """
    from vouch.crypto import multikey
    from vouch.servers.vitals.count import _owner_pins
    from vouch.status.authority import trusted_authority_keys

    out: Dict[str, Dict[str, str]] = {}
    for did, key in _mldsa_entries(entries).items():
        if did not in trusted:
            continue
        raw = trusted_authority_keys({did: trusted[did]})[did].public_bytes_raw()
        out[did] = {"ed25519": multikey.encode_ed25519_public(raw), "mldsa": key}
    try:
        _owner_pins(out, list(trusted))
    except ValueError as e:
        raise VitalsSetupError(f"--mldsa-key: {e}") from None
    return out


def build_vitals(args: Any) -> Tuple[FastAPI, str]:
    """Turn `vouch vitals` flags and the policy into the app and the
    vitals service's DID.

    What the vitals service accepts comes from the policy's ``heartbeat.vitalsService``
    section (agents, interval, missed beats, live_pass lifetime, audience,
    quorum, live_pass values), ``network.allowedHosts`` and
    ``credential.clockSkew``. Where it listens and who it is come from flags
    and the environment.

    Raises:
      VitalsSetupError: the settings cannot work.
    """
    from vouch.exceptions import PolicyError
    from vouch.policy import check_vitals, resolve_policy
    from vouch.servers.common import is_loopback_host
    from vouch.signer import Signer

    try:
        policy = resolve_policy(getattr(args, "policy", None))
        settings = check_vitals(policy)
        revoked_list = RevokedList.of(policy)
        if revoked_list is not None:
            revoked_list.at_start()  # one that cannot be used stops the start
    except PolicyError as e:
        raise VitalsSetupError(str(e)) from None
    agents = list(settings.agents)
    for agent in agents:
        _check_agent(agent)
    interval = settings.interval
    live_pass_seconds = int(settings.live_pass_validity)
    token_text = os.environ.get(VITALS_REVOKE_TOKEN_ENV, "")
    if token_text and not _token_can_be_sent(token_text):
        raise VitalsSetupError(f"{VITALS_REVOKE_TOKEN_ENV}: {_TOKEN_TEXT_RULE}")

    any_did_key = settings.accept_any_did_key or not agents
    if not agents and not settings.accept_any_did_key:
        if not is_loopback_host(args.host):
            raise VitalsSetupError(
                f"refusing to listen on {args.host!r} with no agents: any did:key agent that "
                "can reach this address would get live passes. Name the accepted agents in "
                "heartbeat.vitalsService.agents, or set heartbeat.vitalsService.acceptAnyDidKey to "
                "accept any did:key agent on purpose"
            )

    allowed_hosts = list(policy.network.allowed_hosts)
    quorum_listed = list(settings.quorum_members)

    # Hold the data directory before anything is written: a second vitals
    # service on the same folder is refused here, before it makes an identity.
    data_dir = getattr(args, "data_dir", None) or _default_data_dir()
    _check_policy_outside(
        data_dir, [policy.file, None if revoked_list is None else revoked_list.path]
    )
    revocation, revocation_file = _revocation_registry(data_dir)
    identity, created = _vitals_identity(args)
    did, private_jwk = identity.did, identity.private_jwk
    signer = Signer(private_key=private_jwk, did=did, mldsa_keypair=identity.mldsa)
    quorum_members: Optional[List[str]] = None
    if quorum_listed:
        if did not in quorum_listed:
            raise VitalsSetupError(
                f"heartbeat.vitalsService.quorumMembers does not name this vitals service ({did}): "
                "list every vitals service of the quorum, this one included"
            )
        quorum_members = sorted(set(quorum_listed))
    agent_keys = _AgentKeys(agents)
    trusted = _trusted_authorities(getattr(args, "trusted_authorities", None) or [])
    named = list(getattr(args, "mldsa_keys", None) or [])
    # The ML-DSA keys the policy pins for the same agents and owners count too.
    for known, pin in policy.trust.keys.items():
        if pin.mldsa and (known in agents or known in trusted):
            named.append(f"{known}={pin.mldsa}")
    pinned = _owner_keys(named, trusted)
    agent_pins = _pinned_agents(named, trusted, agents, any_did_key)
    both = getattr(args, "require_post_quantum", True)
    if both:
        for agent in agents:
            if agent.startswith("did:key:") and agent not in agent_pins:
                logger.warning(
                    "vouch vitals: heartbeats of %s are refused until its ML-DSA key is given: "
                    "add --mldsa-key %s=KEY, with the key that `vouch whoami --mldsa-key` prints "
                    "for that agent (or pin it in the policy's trust.keys), or start with "
                    "--no-require-post-quantum",
                    agent,
                    agent,
                )
    try:
        lineage = LineageRegistry(
            path=os.path.join(data_dir, LINEAGE_FILE_NAME), exempt=list(agents)
        )
    except (OSError, ValueError, KeyError) as e:
        raise VitalsSetupError(f"cannot read the lineage file in {data_dir}: {_short(e)}") from None
    try:
        vitals = _AcceptedAgents(
            vitals_did=did,
            key_resolver=agent_keys,
            agent_keys=agent_pins,
            require_post_quantum=both,
            interval_seconds=float(interval),
            max_missed_intervals=settings.max_missed,
            live_pass_valid_seconds=live_pass_seconds,
            require_audience=settings.require_audience,
            quorum_members=quorum_members,
            initial_trust=settings.initial_trust,
            decay_lambda=settings.decay_lambda,
            max_ttl_seconds=int(settings.max_ttl),
            scope=list(settings.scope),
            max_request_age_seconds=int(settings.max_request_age),
            max_clock_skew_seconds=int(policy.credential.clock_skew),
            require_action_leaf_hashes=settings.require_action_leaf_hashes,
            trusted_authorities={**trusted, **pinned} or None,
            require_post_quantum_authority_states=getattr(
                args, "require_post_quantum_states", True
            ),
            max_authority_state_seconds=int(getattr(args, "max_authority_state_seconds", 3600)),
            session_lineage=getattr(args, "session_lineage", None) or "report",
            lapse_requires_reset=bool(getattr(args, "lapse_requires_reset", False)),
            lineage=lineage,
        )
    except HeartbeatError as e:
        raise VitalsSetupError(str(e)) from None
    vitals.accepted = tuple(agents)
    vitals.accept_any_did_key = any_did_key
    if vitals.lapse_requires_reset and vitals.session_lineage == "enforce" and any_did_key:
        logger.warning(
            "--lapse-requires-reset with any did:key accepted: a lapsed session waits for "
            "POST /reset, and when lapsed sessions of agents you did not list fill their room, "
            "new agents you did not list are turned away until you reset them. Reset them all "
            'with POST /reset {"unlisted_lapsed": true}. To avoid it, list the agents you trust '
            "in heartbeat.vitalsService.agents; listed agents are never turned away"
        )
    live_passes = LivePassStore()
    vitals.store = _SessionStore(
        # Forget a session only once it has been quiet for 10 intervals, after
        # it would have lapsed, after any heartbeat that could be replayed into
        # it is too old to be accepted, and after its live pass ran out.
        idle_seconds=vitals.session_idle_seconds(),
        max_per_agent=_MAX_SESSIONS_PER_AGENT,
        max_total=_MAX_SESSIONS,
        clock=lambda: vitals.clock(),
        exempt=agents,
        on_drop=live_passes.delete,
        max_per_other_agent=_MAX_SESSIONS_PER_UNLISTED_AGENT if any_did_key else None,
        evict_idle_seconds=vitals.session_evict_seconds(),
    )
    token = os.environ.pop(VITALS_REVOKE_TOKEN_ENV, "") or None
    counter, count_token = _counter(args, data_dir, signer, trusted, vitals, revocation)
    for name in (
        "VOUCH_KEY",
        "VOUCH_ED25519_SEED",
        "VOUCH_PRIVATE_KEY",
        "VOUCH_KEY_PASSPHRASE",
    ):
        os.environ.pop(name, None)
    app = create_vitals_app(
        coordinator=vitals,
        signer=signer,
        revocation=revocation,
        revoked_list=revoked_list,
        live_pass_store=live_passes,
        revoke_token=token,
        loopback_only=is_loopback_host(args.host),
        allowed_hosts=allowed_hosts,
        counter=counter,
        count_token=count_token,
        post_quantum=getattr(args, "post_quantum_passes", True),
    )
    app.state.mldsa_key = _mldsa_key_of(signer)
    app.state.agent_keys = agent_keys
    app.state.accepts = _accepts_text(agents, any_did_key)
    app.state.created_identity = created
    app.state.revocation_file = revocation_file
    app.state.quorum = quorum_members
    return app, did


def _counter(
    args: Any,
    data_dir: str,
    signer: Any,
    trusted: Mapping[str, Optional[str]],
    vitals: Any,
    revocation: RevocationRegistry,
) -> Tuple[Optional[Any], Optional[str]]:
    """The job counter `--counter` asks for, and the count token, from the
    flags and the environment. The token is taken out of the environment.

    Raises:
      VitalsSetupError: the counter cannot work as asked.
    """
    from vouch.servers.common import is_loopback_host

    count_token = os.environ.pop(VITALS_COUNT_TOKEN_ENV, "") or None
    if count_token is not None and not _token_can_be_sent(count_token):
        raise VitalsSetupError(
            f"{VITALS_COUNT_TOKEN_ENV}: {_TOKEN_TEXT_RULE.replace('revoke token', 'count token')}"
        )
    pinned = list(getattr(args, "mldsa_keys", None) or [])
    if not getattr(args, "counter", False):
        return None, count_token
    if not trusted:
        raise VitalsSetupError(
            "--counter needs --trusted-authority: the owners whose job cards are counted here"
        )
    if not str(signer.did).startswith("did:key:"):
        raise VitalsSetupError(
            "--counter needs a did:key identity for this vitals service: each guard reads the "
            "key that signs its count answers from the DID. Start it with --create-identity, "
            "or give --did a did:key from the keystore"
        )
    if count_token is None and not is_loopback_host(args.host):
        raise VitalsSetupError(
            f"refusing to count job calls on {args.host!r} without {VITALS_COUNT_TOKEN_ENV}: "
            f"anyone who can reach this address could use up a job's limits. Set "
            f"{VITALS_COUNT_TOKEN_ENV} and give it to each guard, or keep the default --host "
            "127.0.0.1"
        )
    owner_keys = _owner_keys(pinned, trusted)
    for owner in trusted:
        if owner not in owner_keys:
            # A card names its agent's keys on its owner's word, and that word
            # counts only under a pinned ML-DSA key.
            logger.warning(
                "vouch vitals: calls under the job cards of %s are refused until its ML-DSA "
                "key is pinned: add --mldsa-key %s=KEY, with the key that "
                "`vouch whoami --mldsa-key` prints for that owner",
                owner,
                owner,
            )
    from vouch.job import FileJobStore
    from vouch.servers.vitals.count import VitalsCounter

    # A card counted here names this service's DID (countedAt.vitals), and
    # that DID is the store it counts in: the counter counts under it, and
    # refuses every card counted somewhere else. Its folder is named after
    # the key, so a new identity starts a counter of its own.
    store_id = str(signer.did)
    jobs_dir = os.path.join(data_dir, "jobs")
    folder = os.path.join(jobs_dir, "vitals-" + store_id[len("did:key:") :])
    try:
        if os.path.isdir(folder):
            store = FileJobStore(store_id, folder)
            store.read()
        else:
            store = FileJobStore(store_id, folder, create=True)
    except (OSError, ValueError) as e:
        raise VitalsSetupError(f"cannot use the job counter in {jobs_dir}: {_short(e)}") from None
    real = os.path.realpath(data_dir)

    def held() -> bool:
        with _HELD_DATA_DIRS_LOCK:
            return real in _HELD_DATA_DIRS

    try:
        counter = VitalsCounter(
            store,
            signer=signer,
            owners=list(trusted),
            owner_keys=owner_keys,
            clock=lambda: _coordinator_now(vitals),
            held=held,
            revocation=revocation,
            # The agents of each job, kept next to its counter so a stop still
            # ends their live passes after a restart.
            families_file=folder + ".families.jsonl",
            # The paused agents, kept the same way: a restart never lifts a
            # pause.
            pauses_file=folder + ".job-pauses.jsonl",
            post_quantum_logs=getattr(args, "post_quantum_logs", True),
            require_post_quantum_logs=getattr(args, "require_post_quantum_logs", True),
            post_quantum=getattr(args, "post_quantum_passes", True),
            require_post_quantum=getattr(args, "require_post_quantum", True),
            agent_keys={
                key_did: {"mldsa": key}
                for key_did, key in _mldsa_entries(getattr(args, "mldsa_keys", None) or []).items()
            },
        )
        # The agents that get no job pass, kept next to the counter so a
        # restart never lifts a freeze.
        from vouch.heartbeat.job_freezes import JobFreezes

        members = _vitals_of(vitals)
        # One log, shared by every member: one writer.
        freezes = JobFreezes(
            folder + ".job-freezes.jsonl",
            signer=signer,
            owner_key=getattr(members[0], "key_resolver", None) if members else None,
            anchor_folder=folder,
            owner_keys=owner_keys,
            **counter.log_rule,
        )
        for one in members:
            one.job_freezes = freezes
    except (OSError, ValueError) as e:
        raise VitalsSetupError(f"cannot use the job counter in {jobs_dir}: {_short(e)}") from None
    from vouch.servers.vitals.family import FamilyWatch

    try:
        # Each card's family record is a signed log; the counter's folder
        # keeps a copy of each head, so a record put back is noticed.
        FamilyWatch(
            counter,
            folder=os.path.join(data_dir, "family"),
            coordinator=vitals,
            revocation=revocation,
            anchor_folder=folder,
        )
    except (OSError, ValueError) as e:
        raise VitalsSetupError(f"cannot keep the family view in {data_dir}: {_short(e)}") from None
    return counter, count_token


def run(args: Any) -> int:
    """Start `vouch vitals` and serve until interrupted. Returns an exit code."""
    import sys

    try:
        import uvicorn  # noqa: F401 - vitals_server needs it
    except ImportError:
        print(
            'vouch vitals needs the server packages: pip install "vouch-protocol[vitals]"',
            file=sys.stderr,
        )
        return 1
    try:
        app, did = build_vitals(args)
    except (VitalsSetupError, ValueError, OSError) as e:
        print(f"vouch vitals: {e}", file=sys.stderr)
        return 1
    if app.state.created_identity:
        from vouch.keys import KeyManager

        print(
            json.dumps(
                {
                    "msg": "made a new vitals service identity; keep its keystore",
                    "vitals": app.state.created_identity,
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
        logger.warning("vouch vitals: cannot start fetching agent keys (%s)", _short(e))
    print(
        json.dumps(
            {
                "msg": "vitals service listening",
                "address": f"{args.host}:{args.port}",
                "vitals": did,
                # What a guard, an agent or a job card is given to check this
                # service's second signature.
                # As a job card's "counted at" line and --vitals-did take them.
                **(
                    {"mldsaKey": app.state.mldsa_key, "keys": f"{did}={app.state.mldsa_key}"}
                    if app.state.mldsa_key
                    else {}
                ),
                "accepts": app.state.accepts,
                "revocations": app.state.revocation_file,
                **(
                    {"counter": app.state.counter.store_id}
                    if getattr(app.state, "counter", None) is not None
                    else {}
                ),
                **({"quorum": app.state.quorum} if app.state.quorum else {}),
            }
        ),
        flush=True,
    )
    vitals_server(app, args.host, args.port, log_level="warning").run()
    return 0


#: Seconds a stop waits for open requests before it ends them.
SHUTDOWN_SECONDS = 2


def vitals_server(app: Any, host: str, port: int, log_level: str = "warning") -> Any:
    """A uvicorn server for the vitals ``app`` that stops promptly: a stop
    (Ctrl-C, SIGTERM, or ``server.stop()``) ends every open family stream at
    once, and ends any other open request after ``SHUTDOWN_SECONDS``."""
    import uvicorn

    class VitalsServer(uvicorn.Server):
        def _close_streams(self) -> None:
            family = getattr(app.state, "family", None)
            if family is not None:
                family.close_streams()

        def handle_exit(self, sig: int, frame: Any) -> None:
            self._close_streams()
            self._signalled = True
            super().handle_exit(sig, frame)

        async def shutdown(self, sockets: Any = None) -> None:
            await super().shutdown(sockets)
            if getattr(self, "_signalled", False):
                # uvicorn hands the signal back to Python next, and the process
                # ends. Python's last garbage collections at exit walk every
                # object in the vitals service, which takes a second or more on
                # a busy machine. Nothing is left to collect that matters at
                # exit, so those objects are set aside and the process ends at
                # once. A stop by ``stop()`` keeps the process going: no change.
                import gc

                gc.freeze()

        def stop(self) -> None:
            self._close_streams()
            self.should_exit = True

    config = uvicorn.Config(
        app,
        host=host,
        port=port,
        log_level=log_level,
        timeout_graceful_shutdown=SHUTDOWN_SECONDS,
    )
    return VitalsServer(config)


__all__ = [
    "DEFAULT_VITALS_PORT",
    "MAX_ACTION_LEAF_HASHES",
    "MAX_HEARTBEAT_BYTES",
    "VITALS_COUNT_TOKEN_ENV",
    "VITALS_DATA_DIR_ENV",
    "VITALS_HOST_ENV",
    "VITALS_PORT_ENV",
    "VITALS_REVOKE_TOKEN_ENV",
    "REVOCATION_FILE_NAME",
    "RevocationNotSaved",
    "VitalsSetupError",
    "LivePassStore",
    "add_arguments",
    "build_vitals",
    "create_vitals_app",
    "run",
]
