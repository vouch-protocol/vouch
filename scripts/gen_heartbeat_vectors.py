#!/usr/bin/env python3
"""Make the heartbeat vectors from the Python reference.

    PYTHONPATH=. python scripts/gen_heartbeat_vectors.py            # write them
    PYTHONPATH=. python scripts/gen_heartbeat_vectors.py --check    # are they up to date?
    PYTHONPATH=. python scripts/gen_heartbeat_vectors.py --digests  # one line per case

Every key, clock, session id and canary secret is fixed, so a run changes
nothing unless the Python code changed. `--digests` prints one line for each
case, so two versions of the code can be compared case by case.

heartbeat-vitals/both-signatures.json is the exception: an ML-DSA key and
signature differ each time, so it is made with `--only
heartbeat-vitals/both-signatures`, and `--check` plays its cases again instead.

The files and what they hold are described in test-vectors/heartbeat-*/README.md
and test-vectors/conformance-receipt/README.md.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import hashlib
import itertools
import json
import os
import random
import sys
import tempfile
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
VECTORS = ROOT / "test-vectors"

T0 = datetime(2026, 3, 1, 12, 0, 0, tzinfo=timezone.utc)
FIXED_URN = "urn:uuid:00000000-0000-4000-8000-000000000001"
SECRET_RULE = (
    "Canary secrets are fixed: the nth secret made in one script (counted from 0) is "
    "the single byte (n + 1) % 256, 32 times."
)


# ---------------------------------------------------------------------------
# Fixed time, randomness and keys
# ---------------------------------------------------------------------------


class _Clock:
    """The one clock every part of a script reads."""

    def __init__(self) -> None:
        self.now = T0

    def __call__(self) -> datetime:
        return self.now


CLOCK = _Clock()


class _PinnedDateTime(datetime):
    @classmethod
    def now(cls, tz=None):  # noqa: A003 - mirrors datetime.now
        return CLOCK.now if tz is None else CLOCK.now.astimezone(tz)


def _both_signer(k: "Key") -> Any:
    """`k`'s signer with an ML-DSA key too: a new one each run."""
    from vouch import Signer
    from vouch.crypto.data_integrity_hybrid import generate_mldsa_keypair

    return Signer(
        private_key=k.jwk,
        did=k.did,
        mldsa_keypair=generate_mldsa_keypair(),
    )


def _uuid_counter() -> Callable[[], uuid.UUID]:
    counter = itertools.count(1)

    def make() -> uuid.UUID:
        return uuid.UUID(f"00000000-0000-4000-8000-{next(counter):012x}")

    return make


@contextlib.contextmanager
def pinned() -> Iterator[None]:
    """Fix every input that is random or read from the clock, for one script."""
    counter = itertools.count()

    def fake_urandom(size: int) -> bytes:
        return bytes([(next(counter) + 1) % 256]) * size

    with contextlib.ExitStack() as stack:
        stack.enter_context(mock.patch("os.urandom", side_effect=fake_urandom))
        stack.enter_context(mock.patch("uuid.uuid4", side_effect=_uuid_counter()))
        stack.enter_context(mock.patch("vouch.credential._new_uuid_urn", return_value=FIXED_URN))
        stack.enter_context(mock.patch("vouch.credential.datetime", _PinnedDateTime))
        stack.enter_context(mock.patch("vouch.crypto.data_integrity.datetime", _PinnedDateTime))
        stack.enter_context(
            mock.patch(
                "vouch.heartbeat.behavioral._now_ns",
                side_effect=lambda: int(CLOCK.now.timestamp()) * 1_000_000_000,
            )
        )
        yield


def secret_of(index: int) -> str:
    """The nth fixed canary secret, as it is revealed on the wire."""
    from vouch.heartbeat.canary import _encode

    return _encode(bytes([(index + 1) % 256]) * 32)


class Key:
    """A fixed Ed25519 key, made from a public name. Test-only key material."""

    def __init__(self, name: str, did: Optional[str] = None) -> None:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        from jwcrypto import jwk

        from vouch import Signer
        from vouch.crypto.multikey import encode_ed25519_public

        self.name = name
        self.seed = hashlib.sha256(f"vouch-heartbeat-vector:{name}".encode()).digest()
        private = Ed25519PrivateKey.from_private_bytes(self.seed)
        raw = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.multikey = encode_ed25519_public(raw)
        self.did = did or "did:key:" + self.multikey
        self.jwk = jwk.JWK.from_pyca(private).export_private()
        self.signer = Signer(private_key=self.jwk, did=self.did)

    def table(self) -> Dict[str, str]:
        return {"did": self.did, "publicKey": self.multikey, "seed": self.seed.hex()}


_KEYS: Dict[str, Key] = {}


def key(name: str, did: Optional[str] = None) -> Key:
    if name not in _KEYS:
        _KEYS[name] = Key(name, did)
    return _KEYS[name]


def at(seconds: float) -> datetime:
    return T0 + timedelta(seconds=seconds)


def iso(moment: datetime) -> str:
    from vouch.timefmt import format_protocol_time

    return format_protocol_time(moment)


def step_iso(moment: datetime) -> str:
    """A step's clock: whole seconds as `iso`, with a fraction when it has one."""
    from vouch.heartbeat.vitals import _seen_iso

    return _seen_iso(moment)


def jcs_text(value: Any) -> str:
    from vouch.crypto import jcs

    return jcs.canonicalize(value).decode("utf-8")


def sign_as(
    body: Dict[str, Any],
    signer: Any,
    *,
    method: Optional[str] = None,
    purpose: str = "assertionMethod",
    created: Optional[datetime] = None,
    in_proof: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """`body` (sidecars kept beside it) signed again by `signer`. Members in
    `in_proof` are added to the proof and signed with it."""
    from vouch.crypto import data_integrity
    from vouch.heartbeat.lineage import SIDECAR_FIELDS

    unsigned = {k: v for k, v in body.items() if k != "proof" and k not in SIDECAR_FIELDS}
    if created is None:
        from vouch.timefmt import parse_protocol_time

        created = parse_protocol_time(body["issued_at"])
    proof = data_integrity.build_proof(
        unsigned,
        signer._raw_priv,
        method or signer.verification_method_id(),
        proof_purpose=purpose,
        created=created,
    )
    if in_proof:
        import base58

        proof = dict({k: v for k, v in proof.items() if k != "proofValue"}, **in_proof)
        signature = signer._raw_priv.sign(data_integrity.hash_data(unsigned, proof))
        proof["proofValue"] = "z" + base58.b58encode(signature).decode("ascii")
    out = dict(body)
    out["proof"] = proof
    return out


def nested(depth: int) -> Any:
    """The number 1 inside `depth` lists."""
    value: Any = 1
    for _ in range(depth):
        value = [value]
    return value


def signed_size(body: Dict[str, Any]) -> int:
    """How long a heartbeat is as a vitals service keeps it: its signed body as
    JCS text, sidecars left out."""
    from vouch.heartbeat.lineage import SIDECAR_FIELDS

    return len(jcs_text({k: v for k, v in body.items() if k not in SIDECAR_FIELDS}).encode())


def edited(body: Dict[str, Any], signer: Any = None, **changes: Any) -> Dict[str, Any]:
    """A copy of `body` with `changes` (a value of `DROP` removes the member),
    signed again by `signer` when one is given."""
    out = json.loads(json.dumps(body))
    for name, value in changes.items():
        if value is DROP:
            out.pop(name, None)
        else:
            out[name] = value
    return sign_as(out, signer) if signer is not None else out


DROP = object()


class Agent:
    """An agent that builds heartbeats with the Python session."""

    def __init__(
        self,
        k: Key,
        session_id: str,
        *,
        audience: Any = None,
        predecessor: Any = "genesis",
        earlier_reveals: int = 2,
        authority_state: Optional[Dict[str, Any]] = None,
    ) -> None:
        from vouch.heartbeat.session import HeartbeatSession

        self.key = k
        self.label = f"{k.name}:{session_id}"
        self.secrets: List[str] = []
        self.session = HeartbeatSession(
            subject_did=k.did,
            session_id=session_id,
            signer=k.signer,
            audience=audience,
            predecessor=predecessor,
            earlier_reveals=earlier_reveals,
            authority_state=authority_state,
            post_quantum=False,
        )

    def _secret(self, size: int) -> bytes:
        """This agent's next canary secret: fixed, and never another agent's."""
        from vouch.heartbeat.canary import _encode

        raw = hashlib.sha256(f"canary:{self.label}:{len(self.secrets)}".encode()).digest()[:size]
        self.secrets.append(_encode(raw))
        return raw

    def beat(
        self, when: datetime, actions: Tuple[bytes, ...] = (b"read:report/1",), calls: int = 1
    ) -> Dict[str, Any]:
        for action in actions:
            self.session.record_action(action)
        # The calls are made at the heartbeat's own time: its lastCallAt.
        made_at = int(when.timestamp()) * 1_000_000_000
        with mock.patch("vouch.heartbeat.behavioral._now_ns", return_value=made_at):
            for n in range(calls):
                self.session.collector.record_api_call(
                    f"https://api.example.com/items/{n}", tokens=10, resource=f"item:{n}"
                )
        with mock.patch("os.urandom", side_effect=self._secret):
            return self.session.build_request(now=when).to_dict()

    def resend(self, when: datetime) -> Dict[str, Any]:
        with mock.patch("os.urandom", side_effect=self._secret):
            return self.session.retry_request(now=when).to_dict()

    def new_session(self, session_id: str) -> None:
        with mock.patch("uuid.uuid4", return_value=uuid.UUID(session_id.split(":")[-1])):
            self.session.start_new_session()


# ---------------------------------------------------------------------------
# The vitals service, made from settings the way `vouch vitals` makes it
# ---------------------------------------------------------------------------

# The authority states here are signed with Ed25519 alone, as 5.0.0 signs them.
ONE_SIGNATURE = {"requirePostQuantumAuthorityStates": False}

VITALS_DEFAULTS: Dict[str, Any] = {
    "agents": [],
    "acceptAnyDidKey": False,
    "interval": 60,
    "maxMissed": 2,
    "livePassValidity": 120,
    "requireAudience": True,
    "quorumMembers": [],
    "initialTrust": 1.0,
    "decayLambda": 0.01,
    "maxTtl": 3600,
    "scope": ["agent_actions"],
    "maxRequestAge": 120,
    "requireActionLeafHashes": True,
    "clockSkewSeconds": 30,
    "sessionLineage": "report",
    "trustedAuthorities": {},
    "maxAuthorityStateSeconds": 3600,
    "lapseRequiresReset": False,
    "maxSessions": 20_000,
    # The heartbeats here carry the Ed25519 signature alone, as 5.0.0 signs
    # them. Those with both are in both-signatures.json.
    "requirePostQuantum": False,
}


def make_vitals(
    settings: Dict[str, Any],
    agent_keys: Dict[str, Optional[str]],
    revoked: List[str],
    lineage_path: Optional[str] = None,
) -> Any:
    """A vitals service as `build_vitals` makes it from the policy and flags."""
    from vouch.heartbeat.lineage import LineageRegistry
    from vouch.servers.vitals import server

    s = dict(VITALS_DEFAULTS, **settings)
    agents = list(s["agents"])
    any_did_key = bool(s["acceptAnyDidKey"]) or not agents
    members = sorted(set(s["quorumMembers"])) or None
    vitals = server._AcceptedAgents(
        vitals_did=s["did"],
        key_resolver=lambda did: (
            None if isinstance(agent_keys.get(did), dict) else agent_keys.get(did)
        ),
        agent_keys={did: k for did, k in agent_keys.items() if isinstance(k, dict)},
        interval_seconds=float(s["interval"]),
        max_missed_intervals=s["maxMissed"],
        live_pass_valid_seconds=int(s["livePassValidity"]),
        require_audience=s["requireAudience"],
        quorum_members=members,
        initial_trust=s["initialTrust"],
        decay_lambda=s["decayLambda"],
        max_ttl_seconds=int(s["maxTtl"]),
        scope=list(s["scope"]),
        max_request_age_seconds=int(s["maxRequestAge"]),
        max_clock_skew_seconds=int(s["clockSkewSeconds"]),
        require_action_leaf_hashes=s["requireActionLeafHashes"],
        trusted_authorities=dict(s["trustedAuthorities"]) or None,
        max_authority_state_seconds=int(s["maxAuthorityStateSeconds"]),
        require_post_quantum_authority_states=s.get("requirePostQuantumAuthorityStates", True),
        require_post_quantum=s["requirePostQuantum"],
        session_lineage=s["sessionLineage"],
        lapse_requires_reset=bool(s["lapseRequiresReset"]),
        lineage=LineageRegistry(path=lineage_path, exempt=agents, background_compaction=False),
        is_revoked=lambda did: did in revoked,
        clock=CLOCK,
    )
    vitals.accepted = tuple(agents)
    vitals.accept_any_did_key = any_did_key
    vitals.store = server._SessionStore(
        idle_seconds=vitals.session_idle_seconds(),
        max_per_agent=server._MAX_SESSIONS_PER_AGENT,
        max_total=int(s["maxSessions"]),
        clock=lambda: vitals.clock(),
        exempt=agents,
        max_per_other_agent=server._MAX_SESSIONS_PER_UNLISTED_AGENT if any_did_key else None,
        evict_idle_seconds=vitals.session_evict_seconds(),
    )
    return vitals


def _result(result: Any) -> Dict[str, Any]:
    return {
        "ok": bool(result.ok),
        "reasons": list(result.reasons),
        "warnings": list(result.warnings),
        "evidence": [jcs_text(e) for e in result.evidence],
        "equivocation": result.equivocation,
        "lineageHead": result.lineage_head,
        "livePass": result.live_pass,
    }


def sha256_text(text: Any) -> Any:
    return hashlib.sha256(text.encode("utf-8")).hexdigest() if isinstance(text, str) else text


def _session_view(state: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """A stored session, with its heartbeat texts given by their SHA-256."""
    if state is None:
        return None
    out = {k: v for k, v in state.items() if k not in ("last_heartbeat", "evidence")}
    if "last_heartbeat" in state:
        out["last_heartbeat_sha256"] = sha256_text(state["last_heartbeat"])
    if "evidence" in state:
        out["evidence_sha256"] = [sha256_text(t) for t in state["evidence"]]
    return out


def _lineage_view(vitals: Any, did: str) -> Dict[str, Any]:
    lineage = vitals.lineage
    head = lineage.head(did)
    if head is not None:
        head = {
            "session": head["session"],
            "key": head["key"],
            "opening_sha256": sha256_text(head.get("opening")),
        }
    out: Dict[str, Any] = {"head": head, "frozenKeys": lineage.frozen_keys(did)}
    records = sorted(lineage.authority_records_of(did), key=lambda r: r["issuer"])
    if records:
        out["authority"] = records
    return out


def _lineage_times(vitals: Any, did: str) -> Dict[str, Any]:
    """When the chain head's session started (`at`) and last beat (`seen`),
    as kept with lapseRequiresReset; checked by the Rust core's own test."""
    head = vitals.lineage.head(did) or {}
    return {k: head[k] for k in ("at", "seen") if k in head}


class Script:
    """One vitals service script: settings, then events in order."""

    def __init__(
        self,
        name: str,
        what: str,
        settings: Dict[str, Any],
        *,
        agent_keys: Optional[Dict[str, Optional[str]]] = None,
        revoked: Optional[List[str]] = None,
        beats: Optional[List[str]] = None,
        journal: Optional[str] = None,
    ) -> None:
        self.name = name
        self.what = what
        self.settings = settings
        self.agent_keys = dict(agent_keys or {})
        self.revoked = list(revoked or [])
        self.beats = beats
        self.journal = journal
        self.steps: List[Tuple[datetime, Dict[str, Any]]] = []

    def heartbeat(self, when: datetime, request: Any) -> "Script":
        text = request if isinstance(request, str) else json.dumps(request, separators=(",", ":"))
        self.steps.append((when, {"type": "heartbeat", "request": text}))
        return self

    def event(self, when: datetime, event: Dict[str, Any]) -> "Script":
        self.steps.append((when, event))
        return self

    def run(self) -> Dict[str, Any]:
        steps = []
        if self.steps:
            # The vitals service starts at the time of the first step.
            CLOCK.now = self.steps[0][0]
        with vitals_of(
            {"settings": self.settings, "agentKeys": self.agent_keys, "revoked": self.revoked,
             "journal": self.journal}
        ) as (vitals, _):  # fmt: skip
            for when, event in self.steps:
                CLOCK.now = when
                step: Dict[str, Any] = {"now": step_iso(when), "event": event}
                step.update(_run_event(vitals, event))
                steps.append(step)
        what = self.what or (
            "This heartbeat fails two checks. The answer is the earlier check's, never "
            + " or ".join(self.beats or [])
            + "."
        )
        case: Dict[str, Any] = {"name": self.name, "what": what}
        if self.beats:
            case["beats"] = self.beats
        case["settings"] = dict(VITALS_DEFAULTS, **self.settings)
        case["agentKeys"] = self.agent_keys
        case["revoked"] = self.revoked
        if self.journal is not None:
            case["journal"] = self.journal
        case["steps"] = steps
        return case


@contextlib.contextmanager
def vitals_of(case: Dict[str, Any]) -> Iterator[Tuple[Any, str]]:
    """The vitals service of a case and the path of its journal. A case with a
    `journal` starts from that text, the way a file store starts from its
    lineage.jsonl."""
    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, "lineage.jsonl")
        given = case.get("journal")
        if given is not None:
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(given)
        vitals = make_vitals(
            case["settings"],
            case["agentKeys"],
            case["revoked"],
            lineage_path=path if given is not None else None,
        )
        yield vitals, path


def _run_event(vitals: Any, event: Dict[str, Any]) -> Dict[str, Any]:
    from vouch.heartbeat.lineage import LineageError

    kind = event["type"]
    if kind == "heartbeat":
        body = json.loads(event["request"])
        out: Dict[str, Any] = {"expect": _result(vitals.validate(body))}
        did, sid = body.get("subject_did"), body.get("session_id")
        if isinstance(did, str) and isinstance(sid, str):
            out["session"] = _session_view(vitals.session_state(did, sid))
            out["lineage"] = _lineage_view(vitals, did)
            times = _lineage_times(vitals, did)
            if times:
                out["lineageTimes"] = times
        return out
    if kind == "authorityState":
        kept, reason = vitals.push_authority_state(event["state"])
        return {"expect": {"kept": kept, "reason": reason}}
    if kind == "reset":
        did = event["did"]
        if "sessionId" in event:
            out = {"expect": {"wasLatched": vitals.reset_session(did, event["sessionId"])}}
            out["session"] = _session_view(vitals.session_state(did, event["sessionId"]))
        elif "newKey" in event:
            try:
                out = {"expect": {"wasFrozen": vitals.rotate_agent_key(did, event["newKey"])}}
            except LineageError as e:
                out = {"expect": {"error": str(e)}}
        else:
            issuer = event["authorityIssuer"]
            dropped = vitals.reset_authority(did, None if issuer == "*" else issuer)
            out = {"expect": {"dropped": dropped}}
        out["lineage"] = _lineage_view(vitals, did)
        return out
    raise ValueError(f"unknown event {kind}")


# ---------------------------------------------------------------------------
# heartbeat-vitals: scripts of heartbeats and what the vitals service answers
# ---------------------------------------------------------------------------


def sid(n: int) -> str:
    return f"urn:uuid:00000000-0000-4000-8000-{n:012x}"


def authority_state(
    issuer: Key,
    subject: str,
    epoch: int,
    *,
    status: str = "active",
    valid_from: datetime = T0,
    seconds: int = 3600,
    number: int = 1,
) -> Dict[str, Any]:
    from vouch.status.authority import sign_authority_state

    return sign_authority_state(
        issuer.signer,
        epoch,
        status=status,
        valid_seconds=seconds,
        valid_from=valid_from,
        subject_did=subject,
        credential_id=f"urn:uuid:00000000-0000-4000-a000-{number:012x}",
        created=valid_from,
        post_quantum=False,
    )


def vitals_scripts() -> List[Script]:
    from vouch.status.authority import authority_state_digest

    val, val2 = key("vitals-1"), key("vitals-2")
    a, b = key("agent-1"), key("agent-2")
    web = key("agent-web", "did:web:agent.example.com")
    auth, auth2 = key("authority-1"), key("authority-2")
    base = {"did": val.did}
    enforce = {"did": val.did, "sessionLineage": "enforce"}
    out: List[Script] = []

    def agent(k: Key = a, n: int = 1, **kw: Any) -> Agent:
        kw.setdefault("audience", val.did)
        return Agent(k, sid(n), **kw)

    # -- accepted heartbeats, resends and replays ---------------------------
    g = agent()
    out.append(
        Script(
            "first_heartbeat_accepted", "A session's first heartbeat gets a live pass.", base
        ).heartbeat(at(0), g.beat(at(0)))
    )
    g = agent()
    s = Script("three_heartbeats_in_order", "Each heartbeat on time gets a live pass.", base)
    for i in range(3):
        s.heartbeat(at(60 * i), g.beat(at(60 * i)))
    out.append(s)

    g = agent()
    h0, h1 = g.beat(at(0)), g.beat(at(60))
    r1, r2 = g.resend(at(61)), g.resend(at(62))
    out.append(
        Script(
            "resend_answered_once",
            "A resend after a lost answer gets a live pass dated from "
            "the first acceptance. An exact copy of it is a replay. A later resend is "
            "answered again.",
            base,
        )
        .heartbeat(at(0), h0)
        .heartbeat(at(60), h1)
        .heartbeat(at(61), r1)
        .heartbeat(at(61), r1)
        .heartbeat(at(62), r2)
    )
    g = agent()
    h0 = g.beat(at(0))
    plain = edited(h0, a.signer, audience=DROP, issued_at=iso(at(1)))
    out.append(
        Script(
            "resend_without_audience",
            "A resend signed again without its audience "
            "is the same heartbeat when the audience is not required.",
            {"did": val.did, "requireAudience": False},
        )
        .heartbeat(at(0), h0)
        .heartbeat(at(1), plain)
    )
    g = agent()
    h0, h1 = g.beat(at(0)), g.beat(at(60))
    out.append(
        Script(
            "older_heartbeat_replayed",
            "A copy of an older heartbeat is refused as out of order, and nothing else changes.",
            base,
        )
        .heartbeat(at(0), h0)
        .heartbeat(at(60), h1)
        .heartbeat(at(70), h0)
    )
    g = agent()
    h0, h1 = g.beat(at(0)), g.beat(at(60))
    out.append(
        Script(
            "same_heartbeat_twice_exact",
            "An exact copy of the heartbeat accepted last is a replay.",
            base,
        )
        .heartbeat(at(0), h0)
        .heartbeat(at(60), h1)
        .heartbeat(at(65), h1)
    )

    # -- missed heartbeats and quiet sessions --------------------------------
    g = agent()
    h0 = g.beat(at(0))
    g.beat(at(60))
    h2 = g.beat(at(120))
    out.append(
        Script(
            "one_missed_with_earlier_reveals",
            "A vitals service that missed one heartbeat checks the chain with the earlier reveals.",
            base,
        )
        .heartbeat(at(0), h0)
        .heartbeat(at(120), h2)
    )
    g = agent()
    h0 = g.beat(at(0))
    for i in (1, 2, 3):
        g.beat(at(60 * i))
    h4, h5 = g.beat(at(240)), g.beat(at(300))
    out.append(
        Script(
            "too_many_missed_by_number",
            "Three heartbeats missed by number with "
            "maxMissed 2: the session lapses, and stays lapsed.",
            base,
        )
        .heartbeat(at(0), h0)
        .heartbeat(at(240), h4)
        .heartbeat(at(300), h5)
    )
    g = agent()
    h0, h1 = g.beat(at(0)), g.beat(at(299))
    out.append(
        Script(
            "too_many_missed_by_clock",
            "The next heartbeat comes five intervals late: it lapses the session by the clock.",
            base,
        )
        .heartbeat(at(0), h0)
        .heartbeat(at(299), h1)
    )
    g = agent()
    h0, h1 = g.beat(at(0)), g.beat(at(179))
    out.append(
        Script("late_within_limit", "Two intervals late by the clock is still taken.", base)
        .heartbeat(at(0), h0)
        .heartbeat(at(179), h1)
    )
    # A beat every 250 ms, with maxMissed 3, lapses after 1.25 s of quiet. The
    # vitals service keeps when each beat came to the microsecond: in whole
    # seconds, the beat at 2.25 s would look 1.25 s after the one at 1.95 s.
    quarter = {"did": val.did, "interval": 0.25, "maxMissed": 3}
    g = agent()
    s = Script(
        "quarter_second_beats",
        "A beat every 250 ms, one of them 50 ms late, keeps the session with "
        "maxMissed 3: when a beat came is kept to the microsecond.",
        quarter,
    )
    for t in (0.95, 1.2, 1.45, 1.7, 1.95, 2.25):
        s.heartbeat(at(t), g.beat(at(t)))
    out.append(s)
    g = agent()
    h0, h1 = g.beat(at(0.95)), g.beat(at(2.25))
    out.append(
        Script(
            "quarter_second_beats_quiet",
            "A beat every 250 ms with maxMissed 3: a beat 1.3 s after the last "
            "one lapses the session.",
            quarter,
        )
        .heartbeat(at(0.95), h0)
        .heartbeat(at(2.25), h1)
    )
    # 1.0 s at a 0.1 s interval is ten intervals, so nine were missed. Python's
    # `1.0 // 0.1` is 9.0 and its plain division is 10.0: every language counts
    # with the division, floor(elapsed / interval).
    g = agent()
    h0, h1 = g.beat(at(0)), g.beat(at(1))
    out.append(
        Script(
            "missed_count_at_an_exact_boundary",
            "A beat every 100 ms with maxMissed 8: a beat 1.0 s after the last one "
            "missed nine, and lapses the session.",
            {"did": val.did, "interval": 0.1, "maxMissed": 8},
        )
        .heartbeat(at(0), h0)
        .heartbeat(at(1), h1)
    )
    g = agent(earlier_reveals=0)
    h0 = g.beat(at(0))
    g.beat(at(60))
    h2, h3 = g.beat(at(120)), g.beat(at(180))
    out.append(
        Script(
            "missed_unverifiable",
            "A heartbeat with too few earlier reveals for "
            "the heartbeats missed lapses the session.",
            base,
        )
        .heartbeat(at(0), h0)
        .heartbeat(at(120), h2)
        .heartbeat(at(180), h3)
    )
    g = agent()
    h0, h1 = g.beat(at(0)), g.beat(at(700))
    out.append(
        Script(
            "quiet_session_forgotten",
            "After ten quiet intervals the session is "
            "forgotten, and the next heartbeat starts a fresh chain.",
            base,
        )
        .heartbeat(at(0), h0)
        .heartbeat(at(700), h1)
    )
    g = agent()
    h0 = g.beat(at(0))
    for i in (1, 2, 3):
        g.beat(at(60 * i))
    h4 = g.beat(at(240))
    g.new_session(sid(2))
    n0 = g.beat(at(250))
    for mode in ("report", "enforce"):
        out.append(
            Script(
                f"lapse_then_new_session_{mode}",
                "A lapsed session may be followed by a new session that names it.",
                {"did": val.did, "sessionLineage": mode},
            )
            .heartbeat(at(0), h0)
            .heartbeat(at(240), h4)
            .heartbeat(at(250), n0)
        )
    out.append(
        Script(
            "lapse_then_new_session_needs_reset",
            "With lapseRequiresReset, a "
            "session that follows a lapsed one waits for the operator's reset.",
            {"did": val.did, "sessionLineage": "enforce", "lapseRequiresReset": True},
        )
        .heartbeat(at(0), h0)
        .heartbeat(at(240), h4)
        .heartbeat(at(250), n0)
        .event(at(251), {"type": "reset", "did": a.did, "sessionId": sid(1)})
        .heartbeat(at(252), edited(n0, a.signer, issued_at=iso(at(252))))
    )
    out.append(
        Script(
            "lapse_requires_reset_report_mode",
            "lapseRequiresReset works in enforce mode only. In report mode a session "
            "that follows a lapsed one is taken with no reset.",
            {"did": val.did, "sessionLineage": "report", "lapseRequiresReset": True},
        )
        .heartbeat(at(0), h0)
        .heartbeat(at(240), h4)
        .heartbeat(at(250), n0)
    )
    g = agent()
    h0, h1 = g.beat(at(0)), g.beat(at(60))
    g.new_session(sid(2))
    n0 = g.beat(at(100))
    out.append(
        Script(
            "lapse_requires_reset_quiet_session",
            "With lapseRequiresReset, a "
            "session that stayed quiet too long counts as lapsed before a late "
            "heartbeat says so.",
            {"did": val.did, "sessionLineage": "enforce", "lapseRequiresReset": True},
        )
        .heartbeat(at(0), h0)
        .heartbeat(at(60), h1)
        .heartbeat(at(400), edited(n0, a.signer, issued_at=iso(at(400))))
    )
    out.append(
        Script(
            "lapse_requires_reset_report_mode_quiet_session",
            "lapseRequiresReset works in enforce mode only. In report mode a session "
            "that stayed quiet too long is not counted as lapsed, and a session that "
            "follows it is taken.",
            {"did": val.did, "sessionLineage": "report", "lapseRequiresReset": True},
        )
        .heartbeat(at(0), h0)
        .heartbeat(at(60), h1)
        .heartbeat(at(400), edited(n0, a.signer, issued_at=iso(at(400))))
    )
    out.extend(_restart_scripts(val, a, agent))
    out.extend(_full_store_scripts(val, a, agent))

    # -- the canary chain ------------------------------------------------------
    g = agent()
    h0, h1, h2 = g.beat(at(0)), g.beat(at(60)), g.beat(at(120))
    wrong = edited(h1, a.signer, canaryReveal=secret_of(200))
    out.append(
        Script(
            "wrong_reveal_breaks_chain",
            "A reveal that does not open the last "
            "commitment breaks the chain for good, with both heartbeats as "
            "evidence. The right reveal after it does not repair it.",
            base,
        )
        .heartbeat(at(0), h0)
        .heartbeat(at(60), wrong)
        .heartbeat(at(61), h1)
        .heartbeat(at(120), h2)
    )
    g = agent()
    h0, h1 = g.beat(at(0)), g.beat(at(60))
    other = edited(
        h1, a.signer, actionLeafHashes=[], actionMerkleRoot=_empty_root(), issued_at=iso(at(61))
    )
    out.append(
        Script(
            "two_heartbeats_one_interval",
            "A second heartbeat with other content "
            "for the interval accepted last breaks the chain.",
            base,
        )
        .heartbeat(at(0), h0)
        .heartbeat(at(60), h1)
        .heartbeat(at(61), other)
    )
    g = agent()
    h0, h1 = g.beat(at(0)), g.beat(at(60))
    late_old = edited(h0, a.signer, issued_at=iso(at(61)))
    out.append(
        Script(
            "older_interval_dated_later",
            "A heartbeat for an older interval dated "
            "after the newest one accepted breaks the chain.",
            base,
        )
        .heartbeat(at(0), h0)
        .heartbeat(at(60), h1)
        .heartbeat(at(61), late_old)
    )
    g = agent()
    h0, h1, h2 = g.beat(at(0)), g.beat(at(60)), g.beat(at(120))
    out.append(
        Script(
            "reset_clears_broken_chain",
            "The operator's reset clears a broken "
            "chain, and the next heartbeat starts a fresh one.",
            base,
        )
        .heartbeat(at(0), h0)
        .heartbeat(at(60), edited(h1, a.signer, canaryReveal=secret_of(200)))
        .event(at(90), {"type": "reset", "did": a.did, "sessionId": sid(1)})
        .event(at(91), {"type": "reset", "did": a.did, "sessionId": sid(1)})
        .heartbeat(at(120), h2)
    )
    g = agent()
    h0 = g.beat(at(0))
    for name, value in (
        ("bad_commitment", {"canaryCommitment": "u" + "A" * 42 + "B"}),
        ("short_reveal", {"canaryReveal": "u" + "A" * 40}),
        ("empty_earlier_reveals", {"canaryEarlierReveals": []}),
        ("commitment_not_text", {"canaryCommitment": 7}),
    ):
        out.append(
            Script(
                f"canary_shape_{name}",
                "A canary value that is not 'u' and 43 "
                "base64url characters in their one spelling is refused.",
                base,
            ).heartbeat(at(0), edited(h0, a.signer, **value))
        )

    # -- signatures --------------------------------------------------------------
    g = agent()
    h0 = g.beat(at(0))
    out.append(
        Script("signature_missing", "A heartbeat with no proof is refused.", base).heartbeat(
            at(0), edited(h0, proof=DROP)
        )
    )
    out.append(
        Script(
            "signature_changed_body", "A heartbeat changed after it was signed is refused.", base
        ).heartbeat(at(0), edited(h0, behavioralDigest=dict(h0["behavioralDigest"], apiCalls=99)))
    )
    out.append(
        Script(
            "signature_wrong_key",
            "A heartbeat signed with another key that names the agent's key is refused.",
            base,
        ).heartbeat(at(0), sign_as(h0, b.signer, method=a.signer.verification_method_id()))
    )
    out.append(
        Script(
            "signature_other_did", "A proof that names another DID's key is refused.", base
        ).heartbeat(at(0), sign_as(h0, b.signer))
    )
    out.append(
        Script(
            "signature_wrong_purpose", "A proof made for another purpose is refused.", base
        ).heartbeat(at(0), sign_as(h0, a.signer, purpose="authentication"))
    )
    out.append(
        Script(
            "signature_key_1_name", "A did:key agent may name its key as #key-1.", base
        ).heartbeat(at(0), sign_as(h0, a.signer, method=a.did + "#key-1"))
    )
    out.append(
        Script(
            "signature_unpublished_key_name",
            "A did:key agent must name its key the way the DID publishes it.",
            base,
        ).heartbeat(at(0), sign_as(h0, a.signer, method=a.did + "#x"))
    )
    gw = agent(web)
    w0 = gw.beat(at(0))
    out.append(
        Script(
            "did_web_agent_listed",
            "A listed did:web agent is checked with the key the host gives for it.",
            {"did": val.did, "agents": [web.did]},
            agent_keys={web.did: web.multikey},
        ).heartbeat(at(0), w0)
    )
    out.append(
        Script(
            "did_web_key_unresolved",
            "When the host has no key for a listed agent, the heartbeat is refused.",
            {"did": val.did, "agents": [web.did]},
            agent_keys={web.did: None},
        ).heartbeat(at(0), w0)
    )
    out.append(
        Script(
            "did_web_wrong_key",
            "A listed did:web agent whose key the host gives as another one is refused.",
            {"did": val.did, "agents": [web.did]},
            agent_keys={web.did: b.multikey},
        ).heartbeat(at(0), w0)
    )

    # -- accepted agents and the audience ----------------------------------------
    out.append(
        Script(
            "did_web_not_listed",
            "A did:web agent that is not listed is refused before anything else is read.",
            base,
        ).heartbeat(at(0), w0)
    )
    gb = agent(b)
    out.append(
        Script(
            "did_key_not_listed",
            "With a list of agents, a did:key agent that is not on it is refused.",
            {"did": val.did, "agents": [a.did]},
        ).heartbeat(at(0), gb.beat(at(0)))
    )
    gb = agent(b)
    out.append(
        Script(
            "any_did_key_with_a_list",
            "acceptAnyDidKey takes any did:key agent next to the listed ones.",
            {"did": val.did, "agents": [web.did], "acceptAnyDidKey": True},
            agent_keys={web.did: web.multikey},
        ).heartbeat(at(0), gb.beat(at(0)))
    )
    g = agent(audience=None)
    h0 = g.beat(at(0))
    out.append(
        Script(
            "audience_missing",
            "A vitals service that requires an audience refuses a heartbeat that names none.",
            base,
        ).heartbeat(at(0), h0)
    )
    out.append(
        Script(
            "audience_not_required",
            "Without requireAudience a heartbeat with no audience is taken.",
            {"did": val.did, "requireAudience": False},
        ).heartbeat(at(0), h0)
    )
    g = agent(audience=val2.did)
    out.append(
        Script(
            "audience_mismatch",
            "A heartbeat meant for another vitals service is "
            "refused, whether or not an audience is required.",
            {"did": val.did, "requireAudience": False},
        ).heartbeat(at(0), g.beat(at(0)))
    )
    g = agent(audience=[val2.did, val.did])
    out.append(
        Script(
            "audience_list", "An audience list that names this vitals service is taken.", base
        ).heartbeat(at(0), g.beat(at(0)))
    )

    # -- dates ----------------------------------------------------------------------
    g = agent()
    h0 = g.beat(at(0))
    for name, now, what in (
        ("too_old", 121, "more than maxRequestAge old"),
        ("oldest_taken", 120, "exactly maxRequestAge old"),
        ("in_future", -31, "more than the clock skew ahead"),
        ("ahead_taken", -30, "exactly the clock skew ahead"),
    ):
        out.append(
            Script(f"issued_at_{name}", f"A heartbeat dated {what}.", base).heartbeat(at(now), h0)
        )

    # -- actions and the digest -------------------------------------------------------
    g = agent()
    h0 = g.beat(at(0), actions=(b"a", b"b", b"c"))
    no_hashes = edited(h0, a.signer, actionLeafHashes=DROP)
    out.append(
        Script(
            "action_leaf_hashes_missing", "A heartbeat without its leaf hashes is refused.", base
        ).heartbeat(at(0), no_hashes)
    )
    out.append(
        Script(
            "action_leaf_hashes_not_required",
            "Without requireActionLeafHashes the root alone is taken.",
            {"did": val.did, "requireActionLeafHashes": False},
        ).heartbeat(at(0), no_hashes)
    )
    out.append(
        Script(
            "action_leaf_hashes_invalid",
            "A leaf hash that is not a multibase SHA-256 value is refused.",
            base,
        ).heartbeat(at(0), edited(h0, a.signer, actionLeafHashes=["zzz"]))
    )
    out.append(
        Script(
            "action_merkle_root_mismatch",
            "A root that is not the root of the leaf hashes is refused.",
            base,
        ).heartbeat(at(0), edited(h0, a.signer, actionMerkleRoot=_empty_root()))
    )
    g = agent()
    out.append(
        Script(
            "no_actions", "A heartbeat with no actions carries the root of an empty tree.", base
        ).heartbeat(at(0), g.beat(at(0), actions=()))
    )
    digest = dict(h0["behavioralDigest"], intentDriftScore=0.0)
    out.append(
        Script(
            "behavioral_digest_invalid",
            "A digest member outside the list, such as the old intentDriftScore, is refused.",
            base,
        ).heartbeat(at(0), edited(h0, a.signer, behavioralDigest=digest))
    )
    digest = dict(h0["behavioralDigest"], lastCallAt="2026-03-01 12:00:00")
    out.append(
        Script(
            "behavioral_digest_last_call_invalid",
            "A lastCallAt that is not a protocol time is refused.",
            base,
        ).heartbeat(at(0), edited(h0, a.signer, behavioralDigest=digest))
    )

    # -- the shape of a request ------------------------------------------------------------
    g = agent()
    h0 = g.beat(at(0))
    big_state = {"pad": "x" * 17000}
    for name, change in (
        ("version", {"version": "2.0"}),
        ("type", {"type": "heartbeat"}),
        ("session_id_missing", {"session_id": DROP}),
        ("session_id_empty", {"session_id": ""}),
        ("session_id_too_long", {"session_id": "s" * 257}),
        ("interval_negative", {"interval_index": -1}),
        ("interval_fraction", {"interval_index": 1.5}),
        ("interval_bool", {"interval_index": True}),
        ("interval_too_large", {"interval_index": 2**53}),
        ("authority_epoch_negative", {"authorityEpoch": -1}),
        ("merkle_root_too_long", {"actionMerkleRoot": "u" + "A" * 128}),
        ("digest_not_object", {"behavioralDigest": []}),
        ("api_calls_negative", {"behavioralDigest": {"apiCalls": -1}}),
        ("audience_empty_list", {"audience": []}),
        ("audience_too_many", {"audience": [val.did] * 17}),
        ("leaf_hash_not_text", {"actionLeafHashes": [1]}),
        ("proof_not_object", {"proof": "proof"}),
        ("authority_digest_shape", {"authorityStateDigest": "abc"}),
        ("authority_state_too_large", {"authorityState": big_state}),
        ("predecessor_empty", {"predecessor": {"session": ""}}),
        ("predecessor_other_text", {"predecessor": "first"}),
        ("lineage_empty", {"lineage": []}),
        ("lineage_too_long", {"lineage": [{}] * 6}),
        ("issued_at_space", {"issued_at": "2026-03-01 12:00:00Z"}),
        ("issued_at_not_text", {"issued_at": 1}),
    ):
        out.append(
            Script(
                f"schema_{name}",
                "A request whose shape is wrong is refused before its signature is read.",
                base,
            ).heartbeat(at(0), edited(h0, **change))
        )
    out.append(
        Script(
            "issued_at_with_offset", "A date written with +00:00 in place of Z.", base
        ).heartbeat(at(0), edited(h0, a.signer, issued_at="2026-03-01T12:00:00+00:00"))
    )
    out.append(
        Script(
            "schema_subject_not_a_did",
            "A subject that is not a DID is refused.",
            {"did": val.did, "agents": ["agent-1"]},
        ).heartbeat(at(0), edited(h0, subject_did="agent-1"))
    )
    first_with_reveal = edited(h0, a.signer, canaryReveal=secret_of(150))
    out.append(
        Script(
            "first_heartbeat_with_reveal", "A session's first heartbeat has no canary reveal.", base
        ).heartbeat(at(0), first_with_reveal)
    )
    h1 = g.beat(at(60))
    out.append(
        Script(
            "later_heartbeat_with_predecessor",
            "Only a session's first heartbeat names the session it follows.",
            base,
        )
        .heartbeat(at(0), h0)
        .heartbeat(at(60), edited(h1, a.signer, predecessor="genesis"))
    )

    # -- session lineage -------------------------------------------------------------
    out.extend(_lineage_scripts(val, a, b, base, enforce))
    out.extend(_opening_scripts(val, a, base, enforce))
    # -- authority state by reference -------------------------------------------------
    out.extend(_authority_scripts(val, a, b, auth, auth2, authority_state_digest))
    # -- limits ------------------------------------------------------------------------
    out.extend(_limit_scripts(val, a, base))
    # -- quorum mode -------------------------------------------------------------------
    members = sorted([val.did, val2.did])
    g = agent(audience=members)
    h0 = g.beat(at(0))
    q = {"did": val.did, "quorumMembers": members}
    out.append(
        Script(
            "quorum_member_live_pass",
            "A quorum member builds the shared live pass: "
            "every member is an issuer, the id comes from the heartbeat, and the "
            "dates from its issued_at.",
            q,
        )
        .heartbeat(at(1), h0)
        .heartbeat(at(2), g.resend(at(2)))
    )
    out.append(
        Script(
            "quorum_too_old", "A quorum member takes a heartbeat at most 15 seconds old.", q
        ).heartbeat(at(16), h0)
    )
    out.append(
        Script(
            "quorum_ahead",
            "A quorum member takes a heartbeat at most 2 seconds ahead of its clock.",
            q,
        ).heartbeat(at(-3), h0)
    )
    # -- each check beaten by the one before it -------------------------------------------
    out.extend(_order_scripts(val, val2, a, web, base, enforce))
    return out


def _empty_root() -> str:
    from vouch.crypto.merkle import compute_action_merkle_root

    return compute_action_merkle_root([])


def _lineage_scripts(
    val: Key, a: Key, b: Key, base: Dict[str, Any], enforce: Dict[str, Any]
) -> List[Script]:
    out: List[Script] = []

    def agent(n: int = 1, **kw: Any) -> Agent:
        kw.setdefault("audience", val.did)
        return Agent(a, sid(n), **kw)

    g = agent()
    out.append(
        Script(
            "lineage_first_use",
            "A vitals service that never saw the agent takes its "
            "first opening and keeps it as the chain head.",
            enforce,
        ).heartbeat(at(0), g.beat(at(0)))
    )
    for mode, settings in (("enforce", enforce), ("report", base)):
        g = agent()
        h0, _ = g.beat(at(0)), g.beat(at(60))
        g.new_session(sid(2))
        n0 = g.beat(at(70))
        old = Agent(a, sid(1), audience=val.did)
        old.beat(at(0))
        o1, o2 = old.beat(at(60)), old.beat(at(120))
        out.append(
            Script(
                f"successor_{mode}",
                "A new session that names the head starts the "
                "next session. In enforce mode the old session is refused from then "
                "on; in report mode it goes on.",
                settings,
            )
            .heartbeat(at(0), h0)
            .heartbeat(at(60), o1)
            .heartbeat(at(70), n0)
            .heartbeat(at(120), o2)
        )
        g = agent()
        h0 = g.beat(at(0))
        lost = Agent(a, sid(5), audience=val.did, predecessor="genesis")
        out.append(
            Script(
                f"genesis_twice_{mode}",
                "A second opening that names genesis while "
                "a head is kept proves nothing: an agent that lost its lineage file "
                "sends it. It is answered with the head.",
                settings,
            )
            .heartbeat(at(0), h0)
            .heartbeat(at(10), lost.beat(at(10)))
        )
        g = agent()
        h0 = g.beat(at(0))
        unknown = Agent(a, sid(6), audience=val.did, predecessor=None)
        out.append(
            Script(
                f"lineage_required_{mode}",
                "An opening that names no predecessor "
                "while a head is kept is answered with the head.",
                settings,
            )
            .heartbeat(at(0), h0)
            .heartbeat(at(10), unknown.beat(at(10)))
        )
        g = agent()
        h0 = g.beat(at(0))
        g.new_session(sid(2))
        n0 = g.beat(at(60))
        copy = Agent(a, sid(3), audience=val.did, predecessor={"session": sid(1)})
        c0 = copy.beat(at(70))
        n1 = g.beat(at(120))
        out.append(
            Script(
                f"equivocation_{mode}",
                "Two openings that follow the same session "
                "in different sessions prove the key is held twice. Enforce mode "
                "freezes the key with the proof; report mode only warns.",
                settings,
            )
            .heartbeat(at(0), h0)
            .heartbeat(at(60), n0)
            .heartbeat(at(70), c0)
            .heartbeat(at(120), n1)
        )
    g = agent()
    h0 = g.beat(at(0))
    g.new_session(sid(2))
    n0 = g.beat(at(60))
    copy = Agent(a, sid(3), audience=val.did, predecessor={"session": sid(1)})
    out.append(
        Script(
            "rotate_key_after_freeze",
            "After a freeze the operator names the new key. Naming the frozen key is refused.",
            enforce,
        )
        .heartbeat(at(0), h0)
        .heartbeat(at(60), n0)
        .heartbeat(at(70), copy.beat(at(70)))
        .event(at(80), {"type": "reset", "did": a.did, "newKey": a.multikey})
        .event(at(81), {"type": "reset", "did": a.did, "newKey": b.multikey})
    )
    g = agent()
    h0 = g.beat(at(0))
    g.new_session(sid(2))
    g.beat(at(60))
    g.new_session(sid(3))
    m0 = g.beat(at(120))
    out.append(
        Script(
            "lineage_links_catch_up",
            "A vitals service that missed a session follows "
            "the earlier openings the next opening carries.",
            enforce,
        )
        .heartbeat(at(0), h0)
        .heartbeat(at(120), m0)
    )
    unlinked = edited(m0, lineage=DROP)
    out.append(
        Script(
            "lineage_gap_without_links",
            "Without the earlier openings, a gap in the chain is a mismatch.",
            enforce,
        )
        .heartbeat(at(0), h0)
        .heartbeat(at(120), unlinked)
    )
    g = agent()
    h0 = g.beat(at(0))
    g.new_session(sid(2))
    n0 = g.beat(at(60))
    copy = Agent(a, sid(3), audience=val.did, predecessor={"session": sid(1)})
    c0 = sign_as(copy.beat(at(70)), a.signer, method=a.did + "#x")
    out.append(
        Script(
            "equivocation_unpublished_key_name",
            "A second opening that names the "
            "key in a way the DID does not publish gives no proof that holds.",
            enforce,
        )
        .heartbeat(at(0), h0)
        .heartbeat(at(60), n0)
        .heartbeat(at(70), c0)
    )
    return out


def _restart_scripts(val: Key, a: Key, agent: Callable[..., Agent]) -> List[Script]:
    """With lapseRequiresReset, a vitals service that starts from its journal
    (a restart) judges the head session by the last heartbeat it took."""
    from vouch.heartbeat.lineage import opening_text, strip_sidecars

    settings = {"did": val.did, "sessionLineage": "enforce", "lapseRequiresReset": True}
    out: List[Script] = []
    g = agent()
    h0 = g.beat(at(0))
    for i in (1, 2):
        g.beat(at(60 * i))
    entry = {"session": sid(1), "key": a.multikey, "opening": opening_text(strip_sidecars(h0))}
    lines = [
        {"op": "succ", "did": a.did, "pred": "genesis", "entry": entry},
        {"op": "head", "did": a.did, "entry": dict(entry, at=iso(at(0)), seen=iso(at(120)))},
    ]
    journal = "".join(
        json.dumps(line, separators=(",", ":"), sort_keys=True) + "\n" for line in lines
    )
    late = g.beat(at(419))
    out.append(
        Script(
            "restart_keeps_a_beating_session",
            "With lapseRequiresReset, the journal says the session's last heartbeat came "
            "at 120 s, and it may be up to an interval (60 s) behind. The vitals service "
            "starts at 419 s, less than a lapse time and an interval later: the session "
            "goes on, and a heartbeat an interval after the record is written down.",
            settings,
            journal=journal,
        )
        .heartbeat(at(419), late)
        .heartbeat(at(449), g.beat(at(449)))
        .heartbeat(at(479), g.beat(at(479)))
    )
    g = agent()
    for i in (0, 1, 2):
        g.beat(at(60 * i))
    out.append(
        Script(
            "restart_keeps_a_lapse",
            "With lapseRequiresReset, the journal says the session's last heartbeat came "
            "at 120 s. The vitals service starts at 420 s, a whole lapse time and the "
            "interval the record may be behind later: the session has lapsed, and stays "
            "lapsed.",
            settings,
            journal=journal,
        ).heartbeat(at(420), g.beat(at(420)))
    )
    g = agent()
    h0 = g.beat(at(0))
    out.append(
        Script(
            "heartbeat_time_written_once_an_interval",
            "With lapseRequiresReset, the time of a heartbeat taken is kept with the "
            "session's chain head at most once an interval, so a restart judges the "
            "session by its last heartbeat, give or take an interval.",
            settings,
        )
        .heartbeat(at(0), h0)
        .heartbeat(at(60), g.beat(at(60)))
        .heartbeat(at(90), g.beat(at(90)))
        .heartbeat(at(120), g.beat(at(120)))
    )
    return out


def _full_store_scripts(val: Key, a: Key, agent: Callable[..., Agent]) -> List[Script]:
    """A store that is full while an agent's session is lapsed. The store
    lets the oldest quiet session go to make room, with lapseRequiresReset
    too. A session it let go is forgotten, but with lapseRequiresReset its
    lapse still holds until a reset. A store full of live sessions refuses a
    newcomer as too_many_sessions."""
    out: List[Script] = []
    strangers = [key(f"stranger-{i}") for i in range(1, 6)]
    reset = {"sessionLineage": "enforce", "lapseRequiresReset": True}
    g = agent()
    h0 = g.beat(at(0))
    g.new_session(sid(2))
    n0 = g.beat(at(260))
    firsts = [agent(k, 10 + i).beat(at(1 + i)) for i, k in enumerate(strangers[:4])]
    for name, extra in (("enforce", reset), ("without_reset", {"sessionLineage": "enforce"})):
        s = Script(
            f"full_store_quiet_session_{name}",
            "maxSessions 4, an open vitals service. The agent opens a session and goes quiet. "
            "Three others take the rest of the room. Once the agent's session is quiet "
            "past its lapse, a fourth newcomer comes, then the agent's own next session. "
            + (
                "With lapseRequiresReset the store still lets the quiet session go to make "
                "room, and the newcomer is taken. The lapse holds all the same: the agent's "
                "next session is refused as predecessor_lapsed, also two days later, and is "
                "taken after the operator's reset."
                if name == "enforce"
                else "Without lapseRequiresReset the quiet session makes room."
            ),
            dict({"did": val.did, "maxSessions": 4}, **extra),
        ).heartbeat(at(0), h0)
        for i in range(3):
            s.heartbeat(at(1 + i), firsts[i])
        s.heartbeat(at(250), edited(firsts[3], strangers[3].signer, issued_at=iso(at(250))))
        s.heartbeat(at(260), n0)
        if name == "enforce":
            later = at(2 * 86400)
            s.heartbeat(later, edited(n0, a.signer, issued_at=iso(later)))
            s.event(
                later + timedelta(seconds=1), {"type": "reset", "did": a.did, "sessionId": sid(1)}
            )
            after = later + timedelta(seconds=2)
            s.heartbeat(after, edited(n0, a.signer, issued_at=iso(after)))
        out.append(s)

    # A store full of live sessions has no quiet one to let go.
    s = Script(
        "full_store_of_live_sessions",
        "maxSessions 3, an open vitals service. Three agents open sessions, and a fourth comes "
        "while all three are still live: it is refused as too_many_sessions.",
        {"did": val.did, "maxSessions": 3},
    )
    for i in range(4):
        s.heartbeat(at(1 + i), firsts[i])
    out.append(s)

    # Lapses of agents that are not listed fill their share of the room
    # (maxSessions 8: a share of 2). A listed agent is never refused. With
    # lapseRequiresReset a lapse the store let go still needs a reset.
    listed = key("agent-listed")
    firsts, lates, nexts = [], [], []
    for i, k in enumerate(strangers[:3]):
        w = agent(k, 20 + i)
        firsts.append(w.beat(at(i)))
        for n in (1, 2, 3):
            w.beat(at(60 * n + i))
        lates.append(w.beat(at(240 + i)))
        w.new_session(sid(30 + i))
        nexts.append(w.beat(at(270 + i)))
    newcomer = agent(strangers[4], 40).beat(at(250))
    own = agent(listed, 41).beat(at(260))
    for name, extra in (("enforce", reset), ("without_reset", {"sessionLineage": "enforce"})):
        s = Script(
            f"unlisted_lapses_fill_their_share_{name}",
            "maxSessions 8, one listed agent, any did:key taken. Three agents that are not "
            "listed lapse. Then a newcomer, the listed agent, and each lapsed agent's next "
            "session. "
            + (
                "With lapseRequiresReset the oldest lapse makes room for the newcomer, and "
                "the listed agent is taken. Every next session is refused as "
                "predecessor_lapsed: a lapse holds until a reset, even once the store let "
                "it go."
                if name == "enforce"
                else "Without lapseRequiresReset the oldest lapse makes room, and every "
                "session is taken."
            ),
            dict(
                {"did": val.did, "maxSessions": 8, "agents": [listed.did], "acceptAnyDidKey": True},
                **extra,
            ),
        )
        for i, first in enumerate(firsts):
            s.heartbeat(at(i), first)
        for i, late in enumerate(lates):
            s.heartbeat(at(240 + i), late)
        s.heartbeat(at(250), newcomer)
        s.heartbeat(at(260), own)
        for i, nxt in enumerate(nexts):
            s.heartbeat(at(270 + i), nxt)
        out.append(s)
    return out


def _opening_scripts(
    val: Key, a: Key, base: Dict[str, Any], enforce: Dict[str, Any]
) -> List[Script]:
    """What a vitals service that keeps a lineage does with an odd first heartbeat:
    it takes it, and in enforce mode a second opening after the same session
    freezes the key."""
    out: List[Script] = []

    def opening(n: int, when: datetime, predecessor: Any = "genesis") -> Dict[str, Any]:
        return Agent(a, sid(n), audience=val.did, predecessor=predecessor).beat(when)

    follow = {"session": sid(1)}
    h0 = opening(1, at(0))
    # A whole number outside the 64-bit range has no exact JSON reading, so
    # the Python reference refuses to sign one: no case here can hold it.
    odd_ones: List[Tuple[str, str, Dict[str, Any], bool]] = [
        ("top_123_levels", "a member 123 lists deep", {"x": nested(123)}, False),
        ("top_124_levels", "a member 124 lists deep", {"x": nested(124)}, False),
        ("top_125_levels", "a member 125 lists deep", {"x": nested(125)}, False),
        ("number_2_64_minus_1", "the whole number 2^64 - 1", {"x": 2**64 - 1}, False),
        ("number_minus_2_63", "the whole number -2^63", {"x": -(2**63)}, False),
        ("proof_124_levels", "a proof member 124 lists deep", {"x": nested(124)}, True),
        ("proof_125_levels", "a proof member 125 lists deep", {"x": nested(125)}, True),
    ]
    for depth in (122, 123):
        odd_ones.append(
            (
                f"digest_{depth}_levels",
                f"a member of behavioralDigest {depth} lists deep",
                {"behavioralDigest": dict(h0["behavioralDigest"], x=nested(depth))},
                False,
            )
        )
    for name, what, change, proof in odd_ones:
        made = opening(2, at(10), follow)
        if proof:
            odd = sign_as(made, a.signer, in_proof=change)
        else:
            odd = edited(made, a.signer, **change)
        for mode, settings in (("report", base), ("enforce", enforce)):
            script = Script(
                f"opening_{name}_{mode}",
                f"A session's first heartbeat with {what}. The vitals service takes it. In "
                "enforce mode a second opening after the same session freezes the key; "
                "report mode refuses nothing.",
                settings,
            )
            script.heartbeat(at(0), h0).heartbeat(at(10), odd)
            script.heartbeat(at(20), opening(3, at(20), follow))
            if mode == "enforce":
                script.heartbeat(at(30), opening(4, at(30), follow))
            out.append(script)

    # A first heartbeat of 4096 bytes, and one byte more: both modes take both.
    def sized(n: int, size: int, when: datetime) -> Dict[str, Any]:
        """An opening padded to `size` bytes. The signature's text is 86 to 88
        letters long, so a few letters are tried until one fits."""
        made = opening(n, when)
        pad = size - signed_size(made) - len(',"x":""')
        for letter in "abcdefgh":
            for each in (pad - 2, pad - 1, pad, pad + 1, pad + 2):
                body = edited(made, a.signer, x=letter * each)
                if signed_size(body) == size:
                    return body
        raise AssertionError(f"no opening of {size} bytes")

    for size in (4096, 4097):
        long = sized(1, size, at(0))
        for mode, settings in (("report", base), ("enforce", enforce)):
            out.append(
                Script(
                    f"opening_{size}_bytes_{mode}",
                    f"A session's first heartbeat {size} bytes long as signed JCS text. "
                    "Both modes take it.",
                    settings,
                ).heartbeat(at(0), long)
            )

    # A journal that holds a successor of session 1 no proof can use: the
    # opening's text was not kept, or it names the key in a way the DID does
    # not publish.
    successor = opening(2, at(10), follow)
    for name, text in (
        ("no_text", None),
        ("unpublished_key_name", jcs_text(sign_as(successor, a.signer, method=a.did + "#x"))),
    ):
        lines = [
            {"op": "succ", "did": a.did, "pred": "genesis",
             "entry": {"session": sid(1), "key": a.multikey, "opening": jcs_text(h0)}},
            {"op": "head", "did": a.did,
             "entry": {"session": sid(1), "key": a.multikey, "opening": jcs_text(h0)}},
            {"op": "succ", "did": a.did, "pred": "session:" + sid(1),
             "entry": {"session": sid(2), "key": a.multikey, "opening": text}},
            {"op": "head", "did": a.did,
             "entry": {"session": sid(2), "key": a.multikey, "opening": text}},
        ]  # fmt: skip
        journal = "".join(
            json.dumps(line, separators=(",", ":"), sort_keys=True) + "\n" for line in lines
        )
        copy = Agent(a, sid(3), audience=val.did, predecessor=follow)
        c0 = copy.beat(at(30))
        out.append(
            Script(
                f"journal_successor_{name}",
                "The journal already holds a successor of session 1 that no proof can use: "
                "its opening's text was not kept, or it names the key in a way the DID does "
                "not publish. A new session that follows session 1 comes next.",
                enforce,
                journal=journal,
            )
            .heartbeat(at(30), c0)
            .heartbeat(at(90), copy.beat(at(90)))
        )
    return out


def _authority_scripts(
    val: Key, a: Key, b: Key, auth: Key, auth2: Key, digest_of: Callable[[Any], str]
) -> List[Script]:
    out: List[Script] = []
    trusted = {"did": val.did, "trustedAuthorities": {auth.did: auth.multikey}, **ONE_SIGNATURE}

    def agent(state: Optional[Dict[str, Any]], n: int = 1) -> Agent:
        return Agent(a, sid(n), audience=val.did, authority_state=state)

    def carrying(
        body: Dict[str, Any], state: Optional[Dict[str, Any]], digest: Optional[str] = None
    ) -> Dict[str, Any]:
        return edited(
            body,
            a.signer,
            authorityState=state if state is not None else DROP,
            authorityStateDigest=digest or (digest_of(state) if state else DROP),
        )

    s3 = authority_state(auth, a.did, 3, seconds=100, number=1)
    g = agent(s3)
    h0 = g.beat(at(0))
    out.append(
        Script(
            "authority_state_taken",
            "A state the vitals service verified goes into the "
            "live pass, and the live pass ends no later than the state.",
            trusted,
        ).heartbeat(at(0), h0)
    )
    full = authority_state(auth, a.did, 3, number=2)
    g = agent(full)
    h0, h1 = g.beat(at(0)), g.beat(at(60))
    out.append(
        Script(
            "authority_state_missing_later",
            "Once a state was seen for the agent, a heartbeat without one is refused.",
            trusted,
        )
        .heartbeat(at(0), h0)
        .heartbeat(at(60), carrying(h1, None))
    )
    out.append(
        Script(
            "authority_issuer_untrusted",
            "A state from an authority this vitals service does not trust is refused.",
            {"did": val.did, "trustedAuthorities": {auth2.did: auth2.multikey}, **ONE_SIGNATURE},
        ).heartbeat(at(0), h0)
    )
    other = authority_state(auth, a.did, 4, number=3)
    swapped = dict(h0, authorityState=other)
    out.append(
        Script(
            "authority_state_swapped",
            "A state swapped beside the signed body does not match the digest the agent signed.",
            trusted,
        ).heartbeat(at(0), swapped)
    )
    out.append(
        Script(
            "authority_digest_without_state",
            "A digest with no state, and none pushed before, is refused.",
            trusted,
        ).heartbeat(at(0), edited(h0, authorityState=DROP))
    )
    suspended = authority_state(auth, a.did, 3, status="suspended", number=4)
    out.append(
        Script(
            "authority_status_not_active",
            "A state that is not active refuses the live pass.",
            trusted,
        ).heartbeat(at(0), agent(suspended).beat(at(0)))
    )
    out.append(
        Script(
            "authority_epoch_mismatch",
            "An epoch the agent states that differs from its state's is refused.",
            trusted,
        ).heartbeat(at(0), edited(h0, a.signer, authorityEpoch=9))
    )
    about_b = authority_state(auth, b.did, 3, number=5)
    out.append(
        Script(
            "authority_state_subject_mismatch", "A state about another agent is refused.", trusted
        ).heartbeat(at(0), carrying(h0, about_b))
    )
    long_state = authority_state(auth, a.did, 3, seconds=7200, number=6)
    out.append(
        Script(
            "authority_state_lifetime_too_long",
            "A state that lasts longer than maxAuthorityStateSeconds is refused.",
            trusted,
        ).heartbeat(at(0), carrying(h0, long_state))
    )
    out.append(
        Script(
            "authority_revoked",
            "A state from an authority this server revoked is refused.",
            trusted,
            revoked=[auth.did],
        ).heartbeat(at(0), h0)
    )
    broken = dict(full, credentialSubject=dict(full["credentialSubject"], status="incident"))
    out.append(
        Script(
            "authority_state_invalid", "A state whose proof does not verify is refused.", trusted
        ).heartbeat(at(0), carrying(h0, broken))
    )
    old = authority_state(auth, a.did, 3, valid_from=at(-7200), number=7)
    out.append(
        Script(
            "authority_state_expired", "An expired state counts as no state.", trusted
        ).heartbeat(at(0), carrying(h0, old))
    )
    padded = dict(full, padding="p" * 8200)
    out.append(
        Script(
            "authority_state_too_large", "A state larger than 8 KiB is refused.", trusted
        ).heartbeat(at(0), carrying(h0, padded))
    )
    newer = authority_state(auth, a.did, 5, number=8)
    out.append(
        Script(
            "authority_push_then_stale",
            "A pushed state with a newer epoch is kept; "
            "a heartbeat with an older one is refused; the same push again is "
            "stale.",
            trusted,
        )
        .event(at(0), {"type": "authorityState", "state": newer})
        .event(at(1), {"type": "authorityState", "state": newer})
        .heartbeat(at(2), edited(h0, a.signer, issued_at=iso(at(2))))
    )
    by_digest = {k: v for k, v in h0.items() if k != "authorityState"}
    out.append(
        Script(
            "authority_state_by_digest",
            "A heartbeat may carry only the digest of a "
            "state pushed before. The operator's reset drops the records.",
            trusted,
        )
        .event(at(0), {"type": "authorityState", "state": full})
        .heartbeat(at(1), by_digest)
        .event(at(2), {"type": "reset", "did": a.did, "authorityIssuer": "*"})
    )
    out.append(
        Script(
            "authority_push_untrusted",
            "A pushed state from an authority that is not trusted is not kept.",
            trusted,
        ).event(
            at(0), {"type": "authorityState", "state": authority_state(auth2, a.did, 1, number=9)}
        )
    )
    both = {
        "did": val.did,
        "trustedAuthorities": {auth.did: auth.multikey, auth2.did: auth2.multikey},
        **ONE_SIGNATURE,
    }
    g = agent(full, n=2)
    k0 = g.beat(at(1))
    out.append(
        Script(
            "authority_held_not_active",
            "A held state of another authority that is "
            "not active refuses the agent's live passes until that authority says it "
            "is active again.",
            both,
        )
        .event(
            at(0),
            {
                "type": "authorityState",
                "state": authority_state(auth2, a.did, 1, status="suspended", number=10),
            },
        )
        .heartbeat(at(1), k0)
        .event(
            at(2),
            {
                "type": "authorityState",
                "state": authority_state(auth2, a.did, 2, valid_from=at(2), number=11),
            },
        )
        .heartbeat(at(3), g.resend(at(3)))
    )
    return out


def _limit_scripts(val: Key, a: Key, base: Dict[str, Any]) -> List[Script]:
    out: List[Script] = []

    def openings(times: List[int], first: int) -> List[Tuple[datetime, Dict[str, Any]]]:
        beats = []
        for i, t in enumerate(times):
            g = Agent(a, sid(first + i), audience=val.did, predecessor=None, earlier_reveals=0)
            beats.append((at(t), g.beat(at(t), actions=(), calls=0)))
        return beats

    s = Script(
        "open_vitals_limit_per_agent",
        "On an open vitals service, an agent that is not listed holds at most 10 live sessions.",
        base,
    )
    for when, beat in openings(list(range(11)), 100):
        s.heartbeat(when, beat)
    out.append(s)
    s = Script(
        "open_vitals_quiet_session_makes_room",
        "A session quiet long enough gives its place to the agent's next one.",
        base,
    )
    for when, beat in openings([0] + [300 + i for i in range(10)], 200):
        s.heartbeat(when, beat)
    out.append(s)
    s = Script(
        "listed_agent_more_sessions",
        "A listed agent is held to the larger limit.",
        {"did": val.did, "agents": [a.did]},
    )
    for when, beat in openings(list(range(11)), 300):
        s.heartbeat(when, beat)
    out.append(s)
    return out


def _order_scripts(
    val: Key, val2: Key, a: Key, web: Key, base: Dict[str, Any], enforce: Dict[str, Any]
) -> List[Script]:
    out: List[Script] = []
    auth = key("authority-1")
    trusted = {"did": val.did, "trustedAuthorities": {auth.did: auth.multikey}, **ONE_SIGNATURE}
    g = Agent(a, sid(1), audience=val.did)
    h0, h1 = g.beat(at(0)), g.beat(at(60))
    w0 = Agent(web, sid(1), audience=val.did).beat(at(0))
    bad_digest = dict(h0["behavioralDigest"], intentDriftScore=0.5)
    out.append(
        Script("order_accepted_agent_before_shape", "", base, beats=["schema_invalid"]).heartbeat(
            at(0), edited(w0, version="9")
        )
    )
    out.append(
        Script("order_shape_before_signature", "", base, beats=["signature_missing"]).heartbeat(
            at(0), edited(h0, version="9", proof=DROP)
        )
    )
    out.append(
        Script("order_signature_before_audience", "", base, beats=["audience_mismatch"]).heartbeat(
            at(0), edited(h0, audience=val2.did)
        )
    )
    out.append(
        Script("order_audience_before_dates", "", base, beats=["issued_at_too_old"]).heartbeat(
            at(500), edited(h0, a.signer, audience=val2.did)
        )
    )
    out.append(
        Script(
            "order_dates_before_actions", "", base, beats=["action_merkle_root_mismatch"]
        ).heartbeat(at(500), edited(h0, a.signer, actionMerkleRoot=_empty_root()))
    )
    out.append(
        Script(
            "order_actions_before_digest", "", base, beats=["behavioral_digest_invalid"]
        ).heartbeat(
            at(0), edited(h0, a.signer, actionMerkleRoot=_empty_root(), behavioralDigest=bad_digest)
        )
    )
    wrong = edited(h1, a.signer, canaryReveal=secret_of(200), behavioralDigest=bad_digest)
    out.append(
        Script(
            "order_digest_and_wrong_reveal",
            "A digest refusal goes on to the canary check, and a wrong reveal still breaks "
            "the chain: both reasons are given.",
            base,
        )
        .heartbeat(at(0), h0)
        .heartbeat(at(60), wrong)
    )
    late = edited(h1, a.signer, behavioralDigest=bad_digest, issued_at=iso(at(299)))
    out.append(
        Script(
            "order_digest_refusal_skips_missed",
            "A heartbeat refused for its digest does not lapse the session.",
            base,
            beats=["missed_heartbeats"],
        )
        .heartbeat(at(0), h0)
        .heartbeat(at(299), late)
    )
    out.append(
        Script("order_missed_before_canary", "", base, beats=["canary_chain_broken"])
        .heartbeat(at(0), h0)
        .heartbeat(
            at(299), edited(h1, a.signer, canaryReveal=secret_of(200), issued_at=iso(at(299)))
        )
    )
    # A frozen key, then a lapsed session of it, a digest refusal and an
    # untrusted authority: the freeze is answered.
    g = Agent(a, sid(1), audience=val.did)
    f0 = g.beat(at(0))
    for i in (1, 2, 3):
        g.beat(at(60 * i))
    f4 = g.beat(at(240))
    g.new_session(sid(2))
    n0 = g.beat(at(250))
    copy = Agent(a, sid(3), audience=val.did, predecessor={"session": sid(1)})
    c0 = copy.beat(at(260))
    f5 = g.beat(at(300))
    out.append(
        Script("order_frozen_before_latched", "", enforce, beats=["session_lapsed"])
        .heartbeat(at(0), f0)
        .heartbeat(at(240), f4)
        .heartbeat(at(250), n0)
        .heartbeat(at(260), c0)
        .heartbeat(at(270), edited(f4, a.signer, issued_at=iso(at(270))))
    )
    out.append(
        Script("order_frozen_before_digest", "", enforce, beats=["behavioral_digest_invalid"])
        .heartbeat(at(0), f0)
        .heartbeat(at(240), f4)
        .heartbeat(at(250), n0)
        .heartbeat(at(260), c0)
        .heartbeat(at(300), edited(f5, a.signer, behavioralDigest=bad_digest))
    )
    untrusted = authority_state(key("authority-2"), a.did, 1, number=20)
    out.append(
        Script("order_latched_before_authority", "", trusted, beats=["authority_issuer_untrusted"])
        .heartbeat(at(0), f0)
        .heartbeat(at(240), f4)
        .heartbeat(
            at(270),
            edited(
                f4,
                a.signer,
                issued_at=iso(at(270)),
                authorityState=untrusted,
                authorityStateDigest=_digest(untrusted),
            ),
        )
    )
    lost = Agent(a, sid(9), audience=val.did, predecessor="genesis", authority_state=untrusted)
    out.append(
        Script(
            "order_authority_before_lineage",
            "",
            dict(trusted, sessionLineage="enforce"),
            beats=["predecessor_mismatch"],
        )
        .heartbeat(at(0), f0)
        .heartbeat(at(10), lost.beat(at(10)))
    )
    return out


def _digest(state: Dict[str, Any]) -> str:
    from vouch.status.authority import authority_state_digest

    return authority_state_digest(state)


def random_scripts(count: int = 20, seed: int = 20261224) -> List[Script]:
    """Scripts made by a seeded random walk: beats on time, late beats, beats
    built and never sent, resends, replays, wrong reveals and clocks that are
    off. Python's answers are what the other languages must give."""
    rng = random.Random(seed)
    val, a = key("vitals-1"), key("agent-1")
    out: List[Script] = []
    for n in range(count):
        settings = {
            "did": val.did,
            "maxMissed": rng.choice([0, 1, 2, 3]),
            "sessionLineage": rng.choice(["off", "report", "enforce"]),
            "requireAudience": rng.random() < 0.7,
        }
        named = settings["requireAudience"] or rng.random() < 0.7
        g = Agent(
            a,
            sid(1000 + n),
            audience=val.did if named else None,
            earlier_reveals=rng.choice([0, 1, 2, 3]),
        )
        s = Script(f"random_{n:02d}", "A random walk.", settings)
        t, sent = 0, []
        h = g.beat(at(t), actions=(b"step:0",))
        s.heartbeat(at(t + rng.randint(0, 3)), h)
        sent.append(h)
        for step in range(rng.randint(4, 8)):
            op = rng.choice(
                ["beat", "beat", "beat", "late", "skip", "resend", "replay", "wrong", "skew"]
            )
            action = (f"step:{step + 1}".encode(),)
            if op == "resend":
                t += rng.randint(1, 20)
                h = g.resend(at(t))
                s.heartbeat(at(t + rng.randint(0, 3)), h)
            elif op == "replay":
                s.heartbeat(at(t + rng.randint(1, 20)), rng.choice(sent))
                continue
            elif op == "skip":
                t += 60
                g.beat(at(t), actions=action)
                continue
            else:
                t += 60 * (rng.randint(2, 6) if op == "late" else 1)
                h = g.beat(at(t), actions=action)
                if op == "wrong" and "canaryReveal" in h:
                    h = edited(h, a.signer, canaryReveal=secret_of(250))
                delay = rng.choice([-40, -20, 20, 130]) if op == "skew" else rng.randint(0, 3)
                s.heartbeat(at(t + delay), h)
            sent.append(h)
        out.append(s)
    return out


# ---------------------------------------------------------------------------
# heartbeat-files: the vitals service's journal, the agent's lineage file and the
# vitals service's revocation file, read and written
# ---------------------------------------------------------------------------


def _journal_records(registry: Any) -> Dict[str, Any]:
    """What a journal gives once it is read: every record, in its order."""
    return {
        "heads": [[did, entry] for did, entry in registry._heads.items()],
        "successions": [
            [did, [[pred, entry] for pred, entry in succ.items()]]
            for did, succ in registry._succ.items()
        ],
        "freezes": [[did, entry] for did, entry in registry._freezes.items()],
        "authority": [[k, entry] for k, entry in registry._authority.items()],
        "lines": registry._journal_lines,
    }


def _read_journal(raw: bytes, exempt: List[str]) -> Dict[str, Any]:
    from vouch.heartbeat.lineage import LineageError, LineageRegistry

    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, "lineage.jsonl")
        with open(path, "wb") as handle:
            handle.write(raw)
        try:
            registry = LineageRegistry(path=path, exempt=exempt, background_compaction=False)
        except LineageError as e:
            text = str(e)
            line = int(text.split(" at line ", 1)[1].split(" ", 1)[0])
            problem = text.split("(", 1)[1].split("):", 1)[0]
            return {"error": {"line": line, "problem": problem}}
        with open(path, "rb") as handle:
            kept = len(handle.read())
        return {"records": _journal_records(registry), "keptBytes": kept}


def files_cases() -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    a = key("agent-1")
    # The journals the vitals service scripts write, read back.
    with pinned():
        scripts = {s.name: s for s in vitals_scripts()}
    played = {}
    for name in (
        "successor_enforce",
        "equivocation_enforce",
        "rotate_key_after_freeze",
        "lineage_links_catch_up",
        "authority_state_by_digest",
        "authority_push_then_stale",
        "authority_state_taken",
        "open_vitals_limit_per_agent",
        "equivocation_unpublished_key_name",
    ):
        with pinned():
            CLOCK.now = T0
            played[name] = scripts[name].run()
    written: Dict[str, str] = {}
    for name in (
        "successor_enforce",
        "equivocation_enforce",
        "rotate_key_after_freeze",
        "lineage_links_catch_up",
        "authority_state_by_digest",
        "authority_push_then_stale",
        "authority_state_taken",
        "open_vitals_limit_per_agent",
        "equivocation_unpublished_key_name",
    ):
        with pinned():
            CLOCK.now = T0
            written[name] = journal_of(played[name])
        out.append(
            {
                "name": f"journal_written_{name}",
                "what": "The journal lines a vitals service writes while it runs the script of the same "
                "name in heartbeat-vitals/vector.json, with its file store.",
                "kind": "journalWritten",
                "script": name,
                "text": written[name],
            }
        )
    for name, text in written.items():
        exempt = list(scripts[name].settings.get("agents", []))
        out.append(
            {
                "name": f"journal_read_{name}",
                "what": "The records a journal gives when it is read at start.",
                "kind": "journal",
                "exempt": exempt,
                "text": text,
                "expect": _read_journal(text.encode(), exempt),
            }
        )
    full = written["equivocation_enforce"]
    lines = full.splitlines(keepends=True)
    head_line = (
        json.dumps(
            {
                "op": "head",
                "did": a.did,
                "entry": {"session": sid(1), "key": None, "opening": None},
            },
            separators=(",", ":"),
            sort_keys=True,
        )
        + "\n"
    )
    damaged = {
        "torn_last_line": (
            full + lines[0][: len(lines[0]) // 2],
            "A line torn by a crash at the end is cut off.",
        ),
        "torn_last_line_is_json": (
            full + head_line.rstrip("\n"),
            "A last line with no newline is cut off, even when it is whole JSON.",
        ),
        "blank_lines": (
            "\n" + lines[0] + "\n  \n" + "".join(lines[1:]),
            "Blank lines are passed over.",
        ),
        "empty": ("", "An empty journal holds no records."),
        "not_json_in_the_middle": (
            lines[0] + "{not json\n" + "".join(lines[1:]),
            "A damaged line before the end stops the start.",
        ),
        "damaged_last_line_with_newline": (
            full + '{"op":\n',
            "A damaged last line that has its newline stops the start.",
        ),
        "unknown_entry": (
            lines[0] + '{"op":"wipe","did":"x"}\n',
            "An entry of a kind this version does not write stops the start.",
        ),
        "entry_not_object": (
            lines[0] + "[1,2]\n",
            "An entry that is not an object stops the start.",
        ),
        "head_without_did": (
            '{"op":"head","entry":{"session":"s","key":null,"opening":null}}\n',
            "A head entry that names no DID stops the start.",
        ),
        "head_malformed": (
            f'{{"op":"head","did":"{a.did}","entry":{{"session":7}}}}\n',
            "A head entry whose session is not text stops the start.",
        ),
        "succession_malformed": (
            f'{{"op":"succ","did":"{a.did}","entry":{{"session":"s"}}}}\n',
            "A succession entry with no predecessor stops the start.",
        ),
        "freeze_malformed": (
            f'{{"op":"freeze","did":"{a.did}","entry":{{"keys":[]}}}}\n',
            "A freeze entry without its keys stops the start.",
        ),
        "authority_malformed": (
            '{"op":"auth","key":"k","entry":{"epoch":"1"}}\n',
            "An authority entry whose epoch is not a number stops the start.",
        ),
        "authority_drop_malformed": (
            '{"op":"auth_drop"}\n',
            "An authority drop that names no record stops the start.",
        ),
        "drop_head_and_unfreeze": (
            full
            + json.dumps({"op": "drop_head", "did": a.did})
            + "\n"
            + json.dumps({"op": "unfreeze", "did": a.did})
            + "\n",
            "A dropped head and a lifted freeze leave no record.",
        ),
    }
    for name, (text, what) in damaged.items():
        out.append(
            {
                "name": f"journal_{name}",
                "what": what,
                "kind": "journal",
                "exempt": [],
                "text": text,
                "expect": _read_journal(text.encode(), []),
            }
        )
    raw = lines[0].encode() + b"\xff\xfe\n"
    out.append(
        {
            "name": "journal_not_utf8",
            "what": "A line that is not UTF-8 stops the start.",
            "kind": "journal",
            "exempt": [],
            "textBase64": _b64(raw),
            "expect": _read_journal(raw, []),
        }
    )
    many = "".join(
        json.dumps(
            {
                "op": "succ",
                "did": a.did,
                "pred": f"session:{sid(n)}",
                "entry": {"session": sid(n + 1), "key": a.multikey, "opening": f'{{"n":{n}}}'},
            },
            separators=(",", ":"),
            sort_keys=True,
        )
        + "\n"
        for n in range(1, 12)
    )
    for exempt in ([], [a.did]):
        out.append(
            {
                "name": "journal_successions_kept" + ("_listed" if exempt else ""),
                "what": "At most 8 successions are kept for an agent, the newest. For an "
                "agent that is not listed only the newest keeps its opening text.",
                "kind": "journal",
                "exempt": exempt,
                "text": many,
                "expect": _read_journal(many.encode(), exempt),
            }
        )
    out.extend(_agent_file_cases(a))
    out.extend(_revocation_file_cases())
    return out


def _b64(raw: bytes) -> str:
    import base64

    return base64.b64encode(raw).decode("ascii")


def read_agent_file(text: Optional[str], did: str) -> Dict[str, Any]:
    """What an agent's lineage file says when a process starts with it."""
    from vouch.heartbeat.lineage import AgentLineageStore, LineageError

    name = hashlib.sha256(did.encode("utf-8")).hexdigest()[:32] + ".json"
    with tempfile.TemporaryDirectory() as folder:
        if text is not None:
            with open(os.path.join(folder, name), "w", encoding="utf-8") as handle:
                handle.write(text)
        try:
            store = AgentLineageStore(did, folder)
        except LineageError as e:
            return {"error": "damaged" if "is damaged" in str(e) else "anotherDid"}
        try:
            return {
                "known": store.known,
                "startsAtGenesis": store.starts_at_genesis,
                "head": store.head,
                "pending": store.pending,
                "openings": store.openings,
                "digests": store.digests,
            }
        finally:
            store.close()


def write_agent_file(did: str, steps: List[Dict[str, Any]]) -> List[str]:
    """The agent's lineage file after each step of `steps`."""
    from vouch.heartbeat.lineage import AgentLineageStore

    name = hashlib.sha256(did.encode("utf-8")).hexdigest()[:32] + ".json"
    texts = []
    with tempfile.TemporaryDirectory() as folder:
        store = AgentLineageStore(did, folder, create=steps[0]["do"] == "create")
        for step in steps:
            if step["do"] == "recordOpening":
                store.record_opening(step["sessionId"], step["opening"], step["digest"])
            elif step["do"] == "confirm":
                store.confirm(step["sessionId"])
            with open(os.path.join(folder, name), encoding="utf-8") as handle:
                texts.append(handle.read())
        store.close()
    return texts


def _agent_file_cases(a: Key) -> List[Dict[str, Any]]:
    from vouch.heartbeat.lineage import AgentLineageStore, LineageError, opening_digest

    out: List[Dict[str, Any]] = []
    name = hashlib.sha256(a.did.encode("utf-8")).hexdigest()[:32] + ".json"

    def load(text: Optional[str]) -> Dict[str, Any]:
        return read_agent_file(text, a.did)

    # Written: made with the key, two openings, a confirm.
    g = Agent(a, sid(1), audience=key("vitals-1").did)
    first = strip_sidecars_dict(g.beat(at(0)))
    g.new_session(sid(2))
    second = strip_sidecars_dict(g.beat(at(60)))
    steps: List[Dict[str, Any]] = [{"do": "create"}]
    for sid_, opening in ((sid(1), first), (sid(2), second)):
        steps.append(
            {
                "do": "recordOpening",
                "sessionId": sid_,
                "opening": opening,
                "digest": opening_digest(opening),
            }
        )
    steps.append({"do": "confirm", "sessionId": sid(2)})
    texts = write_agent_file(a.did, steps)
    out.append(
        {
            "name": "agent_file_written",
            "what": "The agent's lineage file after each step: made with the key, an opening "
            "written before it is sent, another, and a vitals service's yes.",
            "kind": "agentWritten",
            "did": a.did,
            "fileName": name,
            "steps": steps,
            "files": texts,
        }
    )
    for label, text, what in (
        ("missing", None, "No file: the history is not known here."),
        ("made_with_key", texts[0], "A file made with the key: the first session follows genesis."),
        ("pending", texts[2], "An opening no vitals service confirmed yet."),
        ("confirmed", texts[3], "Every opening confirmed."),
        ("not_json", texts[3][:-5], "A damaged file stops the start."),
        ("not_an_object", "[]", "A file that is not an object stops the start."),
        (
            "other_did",
            texts[3].replace(a.did, key("agent-2").did),
            "A file of another DID stops the start.",
        ),
    ):
        out.append(
            {
                "name": f"agent_file_{label}",
                "what": what,
                "kind": "agentFile",
                "did": a.did,
                "fileName": name,
                "text": text,
                "expect": load(text),
            }
        )
    return out


def strip_sidecars_dict(body: Dict[str, Any]) -> Dict[str, Any]:
    from vouch.heartbeat.lineage import strip_sidecars

    return strip_sidecars(body)


def read_revocations(text: str) -> Dict[str, Any]:
    """What a vitals service's revocation file gives at start, or why it cannot start."""
    from vouch.servers.vitals import server

    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, "revocations.json")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT, 0o600)
        os.write(fd, text.encode("utf-8"))
        os.close(fd)
        try:
            store = server._FileRevocationStore(path)
        except server.VitalsSetupError as e:
            return {"error": str(e).split(": ", 1)[1].rsplit(". ", 1)[0]}
        records = sorted(store.list_revocations_sync(), key=lambda r: r.did)
        return {"records": [r.to_dict() for r in records]}


def write_revocations(records: List[Any]) -> str:
    """The revocation file after `records` were revoked, in order."""
    from vouch.servers.vitals import server

    async def go(path: str) -> None:
        store = server._FileRevocationStore(path)
        for record in records:
            await store.add_revocation(record)

    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, "revocations.json")
        asyncio.run(go(path))
        with open(path, encoding="utf-8") as handle:
            return handle.read()


def journal_of(case: Dict[str, Any]) -> str:
    """The journal a vitals service holds once it has run a vitals service case, with
    its file store. A case with a `journal` starts from that text."""
    from vouch.timefmt import parse_protocol_time

    with vitals_of(dict(case, journal=case.get("journal", ""))) as (vitals, path):
        for step in case["steps"]:
            CLOCK.now = parse_protocol_time(step["now"])
            _run_event(vitals, step["event"])
        with open(path, "r", encoding="utf-8") as handle:
            return handle.read()


def _revocation_file_cases() -> List[Dict[str, Any]]:
    from vouch.servers.vitals import server
    from vouch.status.registry import RevocationRecord

    out: List[Dict[str, Any]] = []
    a, b = key("agent-1"), key("agent-2")

    read, write = read_revocations, write_revocations

    records = [
        RevocationRecord(
            did=b.did,
            revoked_at=1772366400,
            reason="key lost",
            revoked_by="did:web:ops.example.com",
        ),
        RevocationRecord(
            did=a.did, revoked_at=1772366460, reason="unspecified", effective_from=1772366500
        ),
    ]
    text = write(records)
    out.append(
        {
            "name": "revocations_written",
            "what": "The revocation file after two "
            "revocations: sorted by DID, one space of indent, keys in order.",
            "kind": "revocationsWritten",
            "records": [r.to_dict() for r in records],
            "text": text,
        }
    )
    for label, body, what in (
        ("read_back", text, "The written file reads back."),
        ("empty_list", '{"version":1,"revocations":[]}', "A file with no revocations."),
        (
            "unknown_member",
            '{"version":1,"revocations":[{"did":"%s","revoked_at":1,'
            '"reason":"x","note":"kept out"}],"extra":true}' % a.did,
            "Members a record does not know are passed over.",
        ),
        ("not_json", '{"version":1,', "A file that is not JSON stops the start."),
        (
            "nan",
            '{"version":1,"revocations":[{"did":"%s","revoked_at":NaN,"reason":"x"}]}' % a.did,
            "NaN is not JSON.",
        ),
        ("no_list", '{"version":1}', "A file without a revocations list stops the start."),
        (
            "list_not_list",
            '{"version":1,"revocations":{}}',
            "A revocations member that is not a list stops the start.",
        ),
        (
            "record_not_object",
            '{"version":1,"revocations":[1]}',
            "A record that is not an object stops the start.",
        ),
        (
            "did_missing",
            '{"version":1,"revocations":[{"revoked_at":1,"reason":"x"}]}',
            "A record with no DID stops the start.",
        ),
        (
            "time_not_whole",
            '{"version":1,"revocations":[{"did":"%s","revoked_at":1.5,"reason":"x"}]}' % a.did,
            "A revocation time that is not a whole number stops the start.",
        ),
        (
            "reason_not_text",
            '{"version":1,"revocations":[{"did":"%s","revoked_at":1,"reason":3}]}' % a.did,
            "A reason that is not text stops the start.",
        ),
        (
            "by_not_text",
            '{"version":1,"revocations":[{"did":"%s","revoked_at":1,'
            '"reason":"x","revoked_by":5}]}' % a.did,
            "A revoked_by that is not text stops the start.",
        ),
    ):
        out.append(
            {
                "name": f"revocations_{label}",
                "what": what,
                "kind": "revocations",
                "text": body,
                "expect": read(body),
            }
        )
    return out


def build_files_vector() -> Tuple[str, List[Dict[str, Any]]]:
    return (
        "The vitals service's journal (lineage.jsonl), the agent's lineage file and the "
        "vitals service's revocation file (revocations.json): what each text gives when it is "
        "read, and the exact text that is written.",
        files_cases(),
    )


# ---------------------------------------------------------------------------
# heartbeat-store: the two methods every vitals service store has
# ---------------------------------------------------------------------------


class StoreModel:
    """The store every vitals service writes through: read(keys) and commit(seen, writes).

    A record is (value, version, keepUntil, dropAfter). At or past keepUntil it
    counts as absent. A record with no dropAfter (a listed agent's) never
    counts toward the limit and is never let go to make room. The others
    share `limit` places. When a commit needs room, the record whose
    dropAfter passed longest ago goes first; with none left to go, the
    answer is "full" and nothing changes."""

    def __init__(self, limit: int) -> None:
        self.limit = limit
        self.records: Dict[str, Tuple[str, int, Optional[float], Optional[float]]] = {}
        self.versions = itertools.count(1)

    def _live(self, now: float) -> Dict[str, Tuple[str, int, Optional[float], Optional[float]]]:
        return {k: r for k, r in self.records.items() if r[2] is None or now < r[2]}

    def read(self, keys: List[str], now: float) -> Dict[str, Optional[Tuple[str, int]]]:
        live = self._live(now)
        return {k: (live[k][0], live[k][1]) if k in live else None for k in keys}

    def commit(
        self, seen: Dict[str, Optional[int]], writes: List[Dict[str, Any]], now: float
    ) -> str:
        live = self._live(now)
        for k, version in seen.items():
            current = live[k][1] if k in live else None
            if current != version:
                return "changed"
        after = dict(live)
        for w in writes:
            if w["value"] is None:
                after.pop(w["key"], None)
            else:
                after[w["key"]] = (w["value"], -1, w["keepUntil"], w["dropAfter"])
        written = {w["key"] for w in writes}
        counted = [k for k, r in after.items() if r[3] is not None]
        over = len(counted) - self.limit
        if over > 0:
            passed = sorted(
                (r[3], k)
                for k, r in after.items()
                if k not in written and r[3] is not None and now >= r[3]
            )
            if len(passed) < over:
                return "full"
            for _, k in passed[:over]:
                del after[k]
        for w in writes:
            if w["value"] is not None:
                value, _, keep, drop = after[w["key"]]
                after[w["key"]] = (value, next(self.versions), keep, drop)
        self.records = after
        return "ok"


def store_cases() -> List[Dict[str, Any]]:
    def W(
        k: str,
        value: Optional[str],
        keep: Optional[float] = None,
        drop: Optional[float] = 2000.0,
        journal: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        return {
            "key": k,
            "value": value,
            "keepUntil": keep,
            "dropAfter": drop,
            "journal": journal or [],
        }

    def case(name: str, what: str, limit: int, steps: List[Dict[str, Any]]) -> Dict[str, Any]:
        model = StoreModel(limit)
        reads: Dict[int, Dict[str, Optional[Tuple[str, int]]]] = {}
        out = []
        for number, step in enumerate(steps):
            if step["do"] == "read":
                got = model.read(step["keys"], step["now"])
                reads[number] = got
                out.append(dict(step, expect={k: (v[0] if v else None) for k, v in got.items()}))
            else:
                seen = {}
                for k, ref in step["seen"].items():
                    found = reads[ref][k] if ref is not None else None
                    seen[k] = found[1] if found is not None else None
                out.append(dict(step, expect=model.commit(seen, step["writes"], step["now"])))
        return {"name": name, "what": what, "limit": limit, "steps": out}

    def R(now: float, *keys: str) -> Dict[str, Any]:
        return {"do": "read", "now": now, "keys": list(keys)}

    def C(now: float, seen: Dict[str, Optional[int]], *writes: Dict[str, Any]) -> Dict[str, Any]:
        return {"do": "commit", "now": now, "seen": seen, "writes": list(writes)}

    cases = []
    scenarios = [
        (
            "write_then_read",
            "A record written after it was read as absent can be read back.",
            5,
            [R(1000, "a"), C(1001, {"a": None}, W("a", "one")), R(1002, "a")],
        ),
        (
            "changed_by_another_commit",
            "A commit made on a read that is no longer current is "
            "refused as changed, and changes nothing.",
            5,
            [
                R(1000, "a"),
                C(1001, {"a": None}, W("a", "first")),
                C(1002, {"a": None}, W("a", "second")),
                R(1003, "a"),
            ],
        ),
        (
            "changed_old_version",
            "A version read before a later commit is no longer current.",
            5,
            [
                R(1000, "a"),
                C(1001, {"a": None}, W("a", "one")),
                R(1002, "a"),
                C(1003, {"a": 2}, W("a", "two")),
                C(1004, {"a": 2}, W("a", "three")),
                R(1005, "a"),
            ],
        ),
        (
            "same_version_twice",
            "Two reads with no commit between give the same version.",
            5,
            [
                C(1000, {"a": None}, W("a", "one")),
                R(1001, "a"),
                R(1002, "a"),
                C(1003, {"a": 2}, W("a", "two")),
                R(1004, "a"),
            ],
        ),
        (
            "all_or_nothing",
            "When one seen record changed, no write of the commit is made.",
            5,
            [
                R(1000, "a", "b"),
                C(1001, {"b": None}, W("b", "taken")),
                C(1002, {"a": None, "b": None}, W("a", "x"), W("b", "y")),
                R(1003, "a", "b"),
            ],
        ),
        (
            "delete",
            "A write with no value removes the record.",
            5,
            [
                C(1000, {"a": None}, W("a", "one")),
                R(1001, "a"),
                C(1002, {"a": 1}, W("a", None)),
                R(1003, "a"),
            ],
        ),
        (
            "keep_until",
            "A record counts as absent from its keepUntil on.",
            5,
            [
                C(1000, {"a": None}, W("a", "one", keep=1010)),
                R(1009, "a"),
                R(1010, "a"),
                C(1011, {"a": None}, W("a", "again")),
                R(1012, "a"),
            ],
        ),
        (
            "full",
            "With every place taken and nothing to let go, the answer is full and nothing changes.",
            2,
            [
                C(1000, {"a": None}, W("a", "1", drop=1100)),
                C(1001, {"b": None}, W("b", "2", drop=1100)),
                C(1002, {"c": None}, W("c", "3", drop=1100)),
                R(1003, "a", "b", "c"),
            ],
        ),
        (
            "make_room",
            "The record whose dropAfter passed longest ago makes room.",
            2,
            [
                C(1000, {"a": None}, W("a", "1", drop=1005)),
                C(1001, {"b": None}, W("b", "2", drop=1003)),
                C(1010, {"c": None}, W("c", "3")),
                R(1011, "a", "b", "c"),
            ],
        ),
        (
            "make_room_at_drop_after",
            "A record may make room from its dropAfter on (now >= dropAfter): one second "
            "before, the answer is full; at that second, it is let go.",
            1,
            [
                C(1000, {"a": None}, W("a", "1", drop=1005)),
                C(1004, {"b": None}, W("b", "2")),
                R(1004, "a", "b"),
                C(1005, {"b": None}, W("b", "2")),
                R(1005, "a", "b"),
            ],
        ),
        (
            "make_room_only_when_passed",
            "A record whose dropAfter has not come yet is never let go to make room.",
            2,
            [
                C(1000, {"a": None}, W("a", "1", drop=1005)),
                C(1001, {"b": None}, W("b", "2", drop=1020)),
                C(1010, {"c": None}, W("c", "3")),
                C(1011, {"d": None}, W("d", "4")),
                R(1012, "a", "b", "c", "d"),
            ],
        ),
        (
            "listed_never_counted",
            "Records with no dropAfter (listed agents) take no place and are never let go.",
            1,
            [
                C(1000, {"l1": None}, W("l1", "x", drop=None)),
                C(1001, {"l2": None}, W("l2", "y", drop=None)),
                C(1002, {"u1": None}, W("u1", "1", drop=1003)),
                C(1010, {"u2": None}, W("u2", "2")),
                C(1011, {"l3": None}, W("l3", "z", drop=None)),
                R(1012, "l1", "l2", "l3", "u1", "u2"),
            ],
        ),
        (
            "rewrite_needs_no_room",
            "Writing a record again takes no new place.",
            1,
            [
                C(1000, {"a": None}, W("a", "1", drop=1100)),
                R(1001, "a"),
                C(1002, {"a": 1}, W("a", "2", drop=1100)),
                R(1003, "a"),
            ],
        ),
        (
            "expired_frees_room",
            "A record past its keepUntil takes no place.",
            1,
            [
                C(1000, {"a": None}, W("a", "1", keep=1005, drop=1100)),
                C(1006, {"b": None}, W("b", "2", drop=1100)),
                R(1007, "a", "b"),
            ],
        ),
        (
            "old_version_after_delete",
            "A version read before a record was removed stays stale once the record is "
            "written again: a store never gives one version twice for one key.",
            5,
            [
                C(1000, {"a": None}, W("a", "one")),
                R(1001, "a"),
                C(1002, {"a": 1}, W("a", None)),
                R(1003, "a"),
                C(1004, {"a": 3}, W("a", "new")),
                C(1005, {"a": 1}, W("a", "stale")),
                R(1006, "a"),
            ],
        ),
        (
            "old_version_after_keep_until",
            "A version read before a record ran out stays stale once the record is written again.",
            5,
            [
                C(1000, {"a": None}, W("a", "one", keep=1010)),
                R(1001, "a"),
                R(1011, "a"),
                C(1012, {"a": 2}, W("a", "new")),
                C(1013, {"a": 1}, W("a", "stale")),
                R(1014, "a"),
            ],
        ),
        (
            "journal_lines_ignored",
            "A memory store keeps no journal; the lines change nothing.",
            5,
            [C(1000, {"a": None}, W("a", "one", journal=['{"op":"head"}'])), R(1001, "a")],
        ),
        (
            "written_record_not_let_go",
            "A record written in the same commit is never the one let go.",
            1,
            [
                C(1000, {"a": None}, W("a", "1", drop=1001)),
                R(1010, "a"),
                C(1011, {"a": 1}, W("a", "2", drop=1001)),
                R(1012, "a"),
            ],
        ),
    ]
    for name, what, limit, steps in scenarios:
        built = case(name, what, limit, [dict(s) for s in steps])
        cases.append(built)
    return cases


def build_store_cases() -> Tuple[str, List[Dict[str, Any]]]:
    return (
        "The store every vitals service writes through: read(keys) and commit(seen, writes), "
        "with the rules in this folder's README. Python's own store has other methods, so "
        "these cases are written from those rules. In seen, a number is the version that the read step of that "
        "number (counted from 0 in the case) gave for the key, and null means the key was "
        "read as absent.",
        store_cases(),
    )


# ---------------------------------------------------------------------------
# conformance-receipt: liveness receipts, built, checked and counted
# ---------------------------------------------------------------------------


def receipt_cases() -> List[Dict[str, Any]]:
    from jwcrypto import jwk

    from vouch.heartbeat import conformance as cr

    prober, other = key("prober-1"), key("prober-2")
    holder, holder2 = key("holder-1"), key("holder-2")
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    jwk_of = {
        k.name: jwk.JWK.from_pyca(Ed25519PrivateKey.from_private_bytes(k.seed)).export_private()
        for k in (prober, other)
    }
    out: List[Dict[str, Any]] = []
    counter = itertools.count(1)

    def receipt(
        result: str,
        observed: datetime,
        *,
        by: Key = prober,
        subject: str = "",
        surface: str = "https://agent.example.com/.well-known/vouch",
        criteria: str = "vouch-conformance/1",
    ) -> Dict[str, Any]:
        number = next(counter)
        CLOCK.now = observed  # the proof is made at the observation
        with mock.patch(
            "vouch.heartbeat.conformance.uuid.uuid4",
            return_value=uuid.UUID(f"00000000-0000-4000-b000-{number:012x}"),
        ):
            return cr.build_conformance_receipt(
                subject=subject or holder.did,
                surface=surface,
                criteria=criteria,
                result=result,
                private_key=jwk_of[by.name],
                did=by.did,
                observed_at=observed,
                post_quantum=False,
            )

    good = receipt("pass", at(0))
    out.append(
        {
            "name": "build_pass",
            "what": "A receipt for one passing observation.",
            "kind": "build",
            "input": {
                "subject": holder.did,
                "surface": good["credentialSubject"]["surface"],
                "criteria": good["credentialSubject"]["criteria"],
                "result": "pass",
                "observedAt": iso(at(0)),
                "prober": prober.name,
                "id": good["id"],
            },
            "expect": good,
        }
    )
    fail = receipt("fail", at(60))
    out.append(
        {
            "name": "build_fail",
            "what": "A receipt for a failed observation.",
            "kind": "build",
            "input": {
                "subject": holder.did,
                "surface": fail["credentialSubject"]["surface"],
                "criteria": fail["credentialSubject"]["criteria"],
                "result": "fail",
                "observedAt": iso(at(60)),
                "prober": prober.name,
                "id": fail["id"],
            },
            "expect": fail,
        }
    )
    for name, change in (
        ("result_other", {"result": "maybe"}),
        ("subject_empty", {"subject": ""}),
        ("surface_empty", {"surface": ""}),
        ("criteria_empty", {"criteria": ""}),
    ):
        args = dict(
            subject=holder.did,
            surface="s",
            criteria="c",
            result="pass",
            private_key=jwk_of[prober.name],
            did=prober.did,
            observed_at=at(0),
            post_quantum=False,
        )
        args.update(change)
        try:
            cr.build_conformance_receipt(**args)
            expect: Dict[str, Any] = {"ok": True}
        except cr.LivenessError as e:
            expect = {"error": str(e)}
        out.append(
            {
                "name": f"build_refused_{name}",
                "what": "A receipt that cannot be made.",
                "kind": "build",
                "input": {
                    {"observed_at": "observedAt", "post_quantum": "postQuantum"}.get(k, k): (
                        iso(v) if isinstance(v, datetime) else v
                    )
                    for k, v in args.items()
                    if k not in ("private_key", "did")
                }
                | {"prober": prober.name},
                "expect": expect,
            }
        )

    def resigned(r: Dict[str, Any], **subject: Any) -> Dict[str, Any]:
        from vouch.crypto import data_integrity

        body = json.loads(json.dumps(r))
        body.pop("proof")
        body["credentialSubject"].update(subject)
        body["proof"] = data_integrity.build_proof(
            body, prober.signer._raw_priv, prober.signer.verification_method_id(), created=at(0)
        )
        return body

    checks = [
        ("good", good, prober, "A receipt that verifies."),
        ("wrong_key", good, other, "Checked with another key."),
        (
            "changed_result",
            dict(good, credentialSubject=dict(good["credentialSubject"], result="fail")),
            prober,
            "Changed after it was signed.",
        ),
        (
            "not_a_receipt",
            dict(good, type=["VerifiableCredential"]),
            prober,
            "Without the ConformanceReceipt type.",
        ),
        (
            "purpose",
            dict(good, proof=dict(good["proof"], proofPurpose="authentication")),
            prober,
            "A proof made for another purpose.",
        ),
        (
            "other_issuer_method",
            dict(
                good,
                proof=dict(good["proof"], verificationMethod=other.signer.verification_method_id()),
            ),
            prober,
            "A proof that names another DID's key.",
        ),
        (
            "result_unknown",
            resigned(good, result="maybe"),
            prober,
            "Signed, with a result that is neither pass nor fail.",
        ),
        ("subject_no_id", resigned(good, id=""), prober, "Signed, with no holder."),
        (
            "observed_bad_time",
            resigned(good, observedAt="2026-03-01 12:00:00"),
            prober,
            "Signed, with a time outside the one grammar.",
        ),
        ("no_proof", {k: v for k, v in good.items() if k != "proof"}, prober, "No proof."),
    ]
    for name, credential, by, what in checks:
        ok, subject = cr.verify_conformance_receipt(
            credential, public_key=by.multikey, require_post_quantum=False
        )
        out.append(
            {
                "name": f"verify_{name}",
                "what": what,
                "kind": "verify",
                "receipt": credential,
                "publicKey": by.multikey,
                "expect": {"ok": ok, "subject": subject},
            }
        )

    p0, p1 = receipt("pass", at(0)), receipt("pass", at(86400 * 10))
    f1 = receipt("fail", at(86400 * 10))
    p_late = receipt("pass", at(86400 * 20 + 25))
    p_other = receipt("pass", at(86400 * 19), subject=holder2.did)
    p_forged = receipt("pass", at(86400 * 19), by=other)
    histories = {
        "none": [],
        "one_pass": [p0],
        "two_passes": [p0, p1],
        "newest_fail_same_time": [p0, p1, f1],
        "fail_then_pass": [f1, p_late],
        "other_holder_and_prober": [p0, p_other, p_forged],
        "future_within_skew": [p0, p_late],
    }
    for hname, history in histories.items():
        for when in (86400 * 20, 86400 * 45):
            now = at(when)
            expect: Dict[str, Any] = {}
            last = cr.last_conformant(
                history,
                prober_public_key=prober.multikey,
                holder=holder.did,
                at_time=now,
                require_post_quantum=False,
            )
            expect["lastConformant"] = (
                last.strftime("%Y-%m-%dT%H:%M:%S.%fZ") if last is not None else None
            )
            expect["trust"] = cr.consumable_trust(
                history,
                at_time=now,
                prober_public_key=prober.multikey,
                holder=holder.did,
                half_life_days=30.0,
                baseline=100.0,
                require_post_quantum=False,
            )
            expect["revoke"] = cr.should_revoke(
                history,
                at_time=now,
                lapse_threshold_days=15,
                prober_public_key=prober.multikey,
                holder=holder.did,
                require_post_quantum=False,
            )
            out.append(
                {
                    "name": f"history_{hname}_day_{when // 86400}",
                    "what": "What a history of receipts says at one time: the last pass, "
                    "the trust (half-life 30 days, baseline 100, skew 30 s) and "
                    "whether to revoke (threshold 15 days).",
                    "kind": "history",
                    "receipts": history,
                    "holder": holder.did,
                    "proberKey": prober.multikey,
                    "at": iso(now),
                    "halfLifeDays": 30.0,
                    "baseline": 100.0,
                    "clockSkewSeconds": 30,
                    "lapseThresholdDays": 15,
                    "expect": expect,
                }
            )
    for name, args in (
        ("half_life_zero", {"half_life_days": 0}),
        ("baseline_negative", {"baseline": -1.0}),
        ("holder_missing", {"holder": ""}),
    ):
        call = dict(
            at_time=at(0),
            prober_public_key=prober.multikey,
            holder=holder.did,
            half_life_days=30.0,
            baseline=100.0,
        )
        call.update(args)
        try:
            cr.consumable_trust([p0], **call)
            expect = {"ok": True}
        except cr.LivenessError as e:
            expect = {"error": str(e)}
        out.append(
            {
                "name": f"trust_refused_{name}",
                "what": "Settings that cannot be used.",
                "kind": "history",
                "receipts": [p0],
                "holder": call["holder"],
                "proberKey": prober.multikey,
                "at": iso(at(0)),
                "halfLifeDays": call["half_life_days"],
                "baseline": call["baseline"],
                "clockSkewSeconds": 30,
                "lapseThresholdDays": 15,
                "expect": expect,
            }
        )
    entry = cr.revocation_entry(
        status_list_credential="https://status.example.com/list/1",
        status_list_index=42,
        entry_id="https://status.example.com/list/1#42",
    )
    out.append(
        {
            "name": "revocation_entry",
            "what": "The credentialStatus entry that revokes a lapsed credential.",
            "kind": "revocationEntry",
            "input": {
                "statusListCredential": "https://status.example.com/list/1",
                "statusListIndex": 42,
                "id": "https://status.example.com/list/1#42",
            },
            "expect": entry,
        }
    )
    return out


def build_receipt_vector() -> Tuple[str, List[Dict[str, Any]]]:
    with pinned():
        cases = receipt_cases()
    return (
        "Liveness receipts (ConformanceReceipt): made, checked, and counted over time into "
        "a trust value and a revoke decision.",
        cases,
    )


# ---------------------------------------------------------------------------
# heartbeat-routes: the vitals service's web routes, request in, answer out
# ---------------------------------------------------------------------------

TOKEN = "operator-token-1"
# Members of an answer that hold the live pass's random id or depend on it.
LIVE_PASS_LOOSE = ["body.live_pass.id", "body.live_pass.proof.proofValue"]


class _PinnedTime:
    """The time module, with time() read from the script's clock."""

    def __getattr__(self, name: str) -> Any:
        import time as real

        return getattr(real, name)

    @staticmethod
    def time() -> float:
        return CLOCK.now.timestamp()


class _NoAnswerRegistry:
    """A revocation registry that cannot say."""

    async def is_revoked(self, did: str) -> bool:
        from vouch.status.registry import RevocationUnavailable

        raise RevocationUnavailable("no answer")

    async def revoke(self, **_: Any) -> Any:
        raise OSError("no answer")


class Route:
    """One routes case: a vitals service, then requests in order."""

    def __init__(
        self,
        name: str,
        what: str,
        settings: Dict[str, Any],
        *,
        agent_keys: Optional[Dict[str, Optional[str]]] = None,
        token: Optional[str] = TOKEN,
        allowed_hosts: Optional[List[str]] = None,
        loopback_only: bool = False,
        revocation: str = "memory",
    ) -> None:
        self.name, self.what, self.settings = name, what, settings
        self.agent_keys = dict(agent_keys or {})
        self.server = {
            "signer": "vitals-1",
            "revokeToken": token,
            "allowedHosts": list(allowed_hosts or []),
            "loopbackOnly": loopback_only,
            "revocation": revocation,
        }
        self.steps: List[Tuple[datetime, Dict[str, Any], List[str]]] = []

    def call(
        self,
        when: datetime,
        method: str,
        path: str,
        *,
        body: Any = None,
        headers: Optional[Dict[str, str]] = None,
        loose: Optional[List[str]] = None,
        fill: Optional[Dict[str, Any]] = None,
    ) -> "Route":
        request: Dict[str, Any] = {
            "method": method,
            "path": path,
            "headers": dict({"host": "vitals.example"}, **(headers or {})),
        }
        if body is not None:
            request["body"] = (
                body if isinstance(body, str) else json.dumps(body, separators=(",", ":"))
            )
            request["headers"].setdefault("content-type", "application/json")
        if fill is not None:
            request["fill"] = fill
            request["headers"].setdefault("content-type", "application/json")
        self.steps.append((when, request, list(loose or [])))
        return self

    def beat(self, when: datetime, heartbeat: Dict[str, Any], **kw: Any) -> "Route":
        return self.call(when, "POST", "/heartbeat", body=heartbeat, **kw)

    def run(self) -> Dict[str, Any]:
        case: Dict[str, Any] = {
            "name": self.name,
            "what": self.what,
            "settings": dict(VITALS_DEFAULTS, **self.settings),
            "agentKeys": self.agent_keys,
            "server": self.server,
            "steps": [
                dict({"now": iso(when), "request": request}, **({"loose": loose} if loose else {}))
                for when, request, loose in self.steps
            ],
        }
        for step, expect in zip(case["steps"], play_route(case)):
            step["expect"] = expect
            if "loose" in step:
                step["loose"] = step.pop("loose")
        return case


def play_route(case: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Run one routes case from what its JSON says: the answer to each request."""
    from starlette.testclient import TestClient

    from vouch.servers.vitals import server
    from vouch.status.registry import MemoryRevocationStore, RevocationRegistry

    settings = dict(case["settings"])
    others = settings.pop("inProcessQuorum", None)
    vitals = make_vitals(settings, case["agentKeys"], [])
    if others:
        from vouch.heartbeat.quorum import HeartbeatQuorum, QuorumVitals

        members = [vitals] + [
            make_vitals(dict(settings, did=did), case["agentKeys"], []) for did in others
        ]
        vitals = HeartbeatQuorum(
            vitals_services=[QuorumVitals(vitals=m) for m in members], threshold=len(members)
        )
    config = case["server"]
    registry: Any = (
        RevocationRegistry(local_store=MemoryRevocationStore(), check_remote=False)
        if config["revocation"] == "memory"
        else _NoAnswerRegistry()
    )
    app = server.create_vitals_app(
        post_quantum=False,
        coordinator=vitals,
        signer=key(config["signer"]).signer,
        revocation=registry,
        revoke_token=config["revokeToken"],
        loopback_only=config["loopbackOnly"],
        allowed_hosts=config["allowedHosts"] or None,
    )
    answers = []
    with TestClient(app, base_url="http://vitals.example") as client:
        for step in case["steps"]:
            from vouch.timefmt import parse_protocol_time

            CLOCK.now = parse_protocol_time(step["now"])
            request = step["request"]
            body = route_fill(request["fill"]) if "fill" in request else request.get("body")
            answer = client.request(
                request["method"],
                request["path"],
                headers=request["headers"],
                content=body.encode("utf-8") if body is not None else None,
            )
            expect: Dict[str, Any] = {"status": answer.status_code}
            kept = {h: answer.headers[h] for h in ("etag", "cache-control") if h in answer.headers}
            if kept:
                expect["headers"] = kept
            body_read = answer.json() if answer.content else None
            if isinstance(body_read, dict) and isinstance(body_read.get("help"), str):
                # The help sentence is not kept in a shared vector: only that
                # the answer gives one.
                del body_read["help"]
                expect["helpGiven"] = True
            expect["body"] = body_read
            answers.append(expect)
    return answers


def route_fill(fill: Dict[str, Any]) -> str:
    """A large body, from its short form: `text` repeated `count` times, or
    `json` with the list at `list` made of `item` repeated `count` times."""
    if "text" in fill:
        return fill["text"] * fill["count"]
    body = json.loads(json.dumps(fill["json"]))
    body[fill["list"]] = [fill["item"]] * fill["count"]
    return json.dumps(body, separators=(",", ":"))


def route_cases() -> List[Route]:
    val, val2 = key("vitals-1"), key("vitals-2")
    a, b = key("agent-1"), key("agent-2")
    auth = key("authority-1")
    base = {"did": val.did}
    enforce = {"did": val.did, "sessionLineage": "enforce"}
    out: List[Route] = []
    path_a = f"/{a.did}/{sid(1)}"
    g = Agent(a, sid(1), audience=val.did)
    h0, h1, _ = g.beat(at(0)), g.beat(at(60)), g.beat(at(120))

    out.append(
        Route("healthz", "What the vitals service says about itself.", base).call(
            at(0), "GET", "/healthz"
        )
    )
    members = sorted([val.did, val2.did])
    out.append(
        Route(
            "healthz_quorum",
            "A quorum member names every member.",
            {"did": val.did, "quorumMembers": members},
        ).call(at(0), "GET", "/healthz")
    )
    out.append(
        Route(
            "healthz_in_process_quorum",
            "A quorum run in one process names its members.",
            {"did": val.did, "inProcessQuorum": [val2.did]},
        ).call(at(0), "GET", "/healthz")
    )
    out.append(
        Route(
            "heartbeat_accepted",
            "A heartbeat that is taken gets the signed live pass, "
            "and the live pass can be fetched until it runs out.",
            base,
        )
        .beat(at(0), h0, loose=LIVE_PASS_LOOSE)
        .call(
            at(1),
            "GET",
            "/live-passes" + path_a,
            loose=["body.id", "body.proof.proofValue", "headers.etag"],
        )
        .call(at(2), "GET", "/sessions" + path_a)
        .call(at(121), "GET", "/live-passes" + path_a)
    )
    out.append(
        Route(
            "heartbeat_refused", "A refusal is an answer with its reasons, status 422.", base
        ).beat(at(0), edited(h0, a.signer, audience=val2.did))
    )
    out.append(
        Route(
            "heartbeat_audience_missing",
            "A heartbeat that names no vitals service is refused with the name to use.",
            base,
        ).beat(at(0), Agent(a, sid(2)).beat(at(0)))
    )
    g2 = Agent(a, sid(3), audience=val.did)
    k0 = g2.beat(at(0))
    g2.beat(at(60))
    g2.beat(at(120))
    g2.beat(at(180))
    k4 = g2.beat(at(240))
    out.append(
        Route(
            "session_lapsed",
            "A lapsed session's live pass is no longer served, and the session status says so.",
            base,
        )
        .beat(at(0), k0, loose=LIVE_PASS_LOOSE)
        .beat(at(240), k4)
        .call(at(241), "GET", f"/live-passes/{a.did}/{sid(3)}")
        .call(at(242), "GET", f"/sessions/{a.did}/{sid(3)}")
    )
    out.append(
        Route(
            "broken_chain_evidence",
            "A broken chain is answered with the heartbeats that broke it.",
            base,
        )
        .beat(at(0), h0, loose=LIVE_PASS_LOOSE)
        .beat(at(60), edited(h1, a.signer, canaryReveal=secret_of(200)))
        .call(at(61), "GET", "/sessions" + path_a)
    )
    for name, headers, what in (
        (
            "content_type_text",
            {"content-type": "text/plain"},
            "A body that is not JSON by its type is refused.",
        ),
        (
            "content_type_with_charset",
            {"content-type": "application/json; charset=utf-8"},
            "A JSON type with a charset is taken.",
        ),
    ):
        out.append(
            Route(f"heartbeat_{name}", what, base).call(
                at(0), "POST", "/heartbeat", body=h0, headers=headers, loose=LIVE_PASS_LOOSE
            )
        )
    out.append(
        Route(
            "heartbeat_body_too_large", "A body over 1 MiB is refused before it is read.", base
        ).call(at(0), "POST", "/heartbeat", fill={"text": " ", "count": 1024 * 1024 + 1})
    )
    out.append(
        Route(
            "heartbeat_too_many_leaf_hashes",
            "More than 10,000 leaf hashes are refused before anything else is checked.",
            base,
        ).call(
            at(0),
            "POST",
            "/heartbeat",
            fill={
                "json": h0,
                "list": "actionLeafHashes",
                "item": h0["actionLeafHashes"][0],
                "count": 10001,
            },
        )
    )
    for name, body, what in (
        ("not_json", "{", "A body that is not JSON."),
        ("nan", '{"subject_did":NaN}', "NaN is not JSON."),
        ("not_object", "[1]", "A body that is not an object."),
        ("no_session", {"subject_did": a.did}, "A body with no session."),
        ("did_not_text", {"subject_did": 7, "session_id": "s"}, "A DID that is not text."),
        (
            "did_too_long",
            {"subject_did": "did:key:" + "z" * 1020, "session_id": "s"},
            "A DID longer than 1024 characters.",
        ),
        ("issued_at_not_text", dict(h0, issued_at=5), "A date that is not text."),
        ("canary_not_text", dict(h0, canaryCommitment=5), "A canary value that is not text."),
        (
            "canary_too_long",
            dict(h0, canaryReveal="u" * 129),
            "A canary value over 128 characters.",
        ),
    ):
        out.append(
            Route(f"heartbeat_body_{name}", what, base).call(at(0), "POST", "/heartbeat", body=body)
        )
    out.append(
        Route(
            "heartbeat_revoked",
            "A revoked agent is refused, and its live pass is no longer served.",
            base,
        )
        .beat(at(0), h0, loose=LIVE_PASS_LOOSE)
        .call(
            at(10),
            "POST",
            "/revoke",
            body={"did": a.did, "reason": "key lost"},
            headers={"authorization": f"Bearer {TOKEN}"},
        )
        .beat(at(60), h1)
        .call(at(61), "GET", "/live-passes" + path_a)
        .call(at(62), "GET", "/sessions" + path_a)
    )
    out.append(
        Route(
            "revocation_unavailable",
            "When revocation cannot be asked, nothing is signed or served.",
            base,
            revocation="unavailable",
        )
        .beat(at(0), h0)
        .call(at(1), "GET", "/sessions" + path_a)
        .call(
            at(2),
            "POST",
            "/revoke",
            body={"did": a.did},
            headers={"authorization": f"Bearer {TOKEN}"},
        )
    )
    out.append(
        Route(
            "live_pass_not_modified",
            "A live pass fetched again with its ETag is not sent again.",
            base,
        )
        .beat(at(0), h0, loose=LIVE_PASS_LOOSE)
        .call(
            at(1),
            "GET",
            "/live-passes" + path_a,
            loose=["body.id", "body.proof.proofValue", "headers.etag"],
        )
        .call(at(2), "GET", f"/live-passes/{b.did}/{sid(1)}")
    )
    out.append(
        Route(
            "revoke_not_enabled",
            "Without an operator token, revoke and reset are turned off.",
            base,
            token=None,
        )
        .call(at(0), "POST", "/revoke", body={"did": a.did})
        .call(at(1), "POST", "/reset", body={"did": a.did, "session_id": sid(1)})
    )
    out.append(
        Route("revoke_checks", "Revoke asks for the operator and a well formed body.", base)
        .call(
            at(0), "POST", "/revoke", body={"did": a.did}, headers={"authorization": "Bearer wrong"}
        )
        .call(
            at(1),
            "POST",
            "/revoke",
            body={"did": a.did},
            headers={"authorization": f"Basic {TOKEN}"},
        )
        .call(
            at(2),
            "POST",
            "/revoke",
            body={"did": a.did},
            headers={"authorization": f"Bearer {TOKEN}", "content-type": "text/plain"},
        )
        .call(
            at(3),
            "POST",
            "/revoke",
            body={"reason": "x"},
            headers={"authorization": f"Bearer {TOKEN}"},
        )
        .call(
            at(4),
            "POST",
            "/revoke",
            body={"did": a.did, "reason": 5},
            headers={"authorization": f"Bearer {TOKEN}"},
        )
        .call(at(5), "POST", "/revoke", body="[]", headers={"authorization": f"Bearer {TOKEN}"})
        .call(at(5), "POST", "/revoke", body={"did": a.did})
        .call(at(5), "POST", "/revoke", body="x", headers={"content-type": "text/plain"})
        .call(
            at(6),
            "POST",
            "/revoke",
            body={"did": a.did, "revoked_by": "did:web:ops.example"},
            headers={"authorization": f"Bearer {TOKEN}"},
        )
    )
    out.append(
        Route(
            "reset_checks",
            "Reset asks for the operator before it looks at the body: a wrong token, "
            "another scheme or no token at all is refused, whatever the body is.",
            base,
        )
        .call(
            at(0),
            "POST",
            "/reset",
            body={"did": a.did, "session_id": sid(1)},
            headers={"authorization": "Bearer wrong"},
        )
        .call(
            at(1),
            "POST",
            "/reset",
            body={"did": a.did, "session_id": sid(1)},
            headers={"authorization": f"Basic {TOKEN}"},
        )
        .call(at(2), "POST", "/reset", body={"did": a.did, "session_id": sid(1)})
        .call(at(3), "POST", "/reset", body="x", headers={"content-type": "text/plain"})
        .call(at(4), "POST", "/reset", body={"did": a.did, "new_key": b.multikey})
    )
    g3 = Agent(a, sid(1), audience=val.did)
    j0 = g3.beat(at(0))
    g3.new_session(sid(2))
    n0 = g3.beat(at(60))
    copy = Agent(a, sid(4), audience=val.did, predecessor={"session": sid(1)})
    out.append(
        Route(
            "reset_routes",
            "The operator's reset: one session, a new key after a "
            "freeze, and the authority records.",
            enforce,
        )
        .beat(at(0), j0, loose=LIVE_PASS_LOOSE)
        .beat(at(60), edited(h1, a.signer, canaryReveal=secret_of(200)))
        .call(
            at(61),
            "POST",
            "/reset",
            body={"did": a.did, "session_id": sid(1)},
            headers={"authorization": f"Bearer {TOKEN}"},
        )
        .call(
            at(62),
            "POST",
            "/reset",
            body={"did": a.did},
            headers={"authorization": f"Bearer {TOKEN}"},
        )
        .beat(at(63), n0, loose=LIVE_PASS_LOOSE)
        .beat(at(70), copy.beat(at(70)))
        .call(at(71), "GET", f"/equivocations/{a.did}")
        .call(at(72), "GET", f"/lineage/{a.did}")
        .call(
            at(73),
            "POST",
            "/reset",
            body={"did": a.did, "new_key": a.multikey},
            headers={"authorization": f"Bearer {TOKEN}"},
        )
        .call(
            at(74),
            "POST",
            "/reset",
            body={"did": a.did, "new_key": "not a key"},
            headers={"authorization": f"Bearer {TOKEN}"},
        )
        .call(
            at(75),
            "POST",
            "/reset",
            body={"did": a.did, "new_key": b.multikey},
            headers={"authorization": f"Bearer {TOKEN}"},
        )
        .call(at(76), "GET", f"/lineage/{a.did}")
        .call(
            at(77),
            "POST",
            "/reset",
            body={"did": a.did, "authority_issuer": "*"},
            headers={"authorization": f"Bearer {TOKEN}"},
        )
        .call(
            at(78),
            "POST",
            "/reset",
            body={"did": a.did, "authority_issuer": 5},
            headers={"authorization": f"Bearer {TOKEN}"},
        )
    )
    trusted = {"did": val.did, "trustedAuthorities": {auth.did: auth.multikey}, **ONE_SIGNATURE}
    state = authority_state(auth, a.did, 2, number=30)
    out.append(
        Route(
            "authority_state_push",
            "Anyone may push a newer authority state; only one that verifies is kept.",
            trusted,
        )
        .call(at(0), "POST", "/authority-state", body=state)
        .call(at(1), "POST", "/authority-state", body=state)
        .call(
            at(2),
            "POST",
            "/authority-state",
            body="{",
        )
        .call(at(3), "POST", "/authority-state", body="[]")
        .call(at(4), "POST", "/authority-state", body=state, headers={"content-type": "text/plain"})
    )
    out.append(
        Route("lineage_and_equivocations_empty", "An agent the vitals service never saw.", base)
        .call(at(0), "GET", f"/lineage/{a.did}")
        .call(at(1), "GET", f"/equivocations/{a.did}")
        .call(at(2), "GET", f"/sessions/{a.did}/{sid(1)}")
        .call(at(3), "GET", f"/live-passes/{a.did}/{sid(1)}")
    )
    out.append(
        Route(
            "host_allowed",
            "A vitals service with allowed host names answers only those.",
            base,
            allowed_hosts=["vitals.example"],
        )
        .call(at(0), "GET", "/healthz")
        .call(at(1), "GET", "/healthz", headers={"host": "vitals.example:8443"})
        .call(at(2), "GET", "/healthz", headers={"host": "evil.example"})
    )
    out.append(
        Route(
            "host_loopback",
            "A vitals service on this machine answers only this machine's names.",
            base,
            loopback_only=True,
        )
        .call(at(0), "GET", "/healthz", headers={"host": "localhost:8080"})
        .call(at(1), "GET", "/healthz", headers={"host": "127.0.0.1"})
        .call(at(2), "GET", "/healthz", headers={"host": "[::1]:8080"})
        .call(at(3), "GET", "/healthz", headers={"host": "rebind.example"})
    )
    return out


def build_routes_vector() -> Tuple[str, List[Dict[str, Any]]]:
    with pinned():
        routes = route_cases()
    cases = []
    for route in routes:
        with pinned(), mock.patch("vouch.status.registry.time", _PinnedTime()):
            CLOCK.now = T0
            cases.append(route.run())
    return (
        "The vitals service's web routes: method, path, headers and body in; status, chosen "
        "headers and body out.",
        cases,
    )


# ---------------------------------------------------------------------------
# heartbeat-agent: what an agent signs and sends, step by step
# ---------------------------------------------------------------------------


class _FailingSigner:
    """A signer whose signing fails (a remote signer that timed out)."""

    def __init__(self, k: Key) -> None:
        self.did = k.did
        self._k = k

    def verification_method_id(self) -> str:
        return self._k.signer.verification_method_id()

    @property
    def _sign_func(self) -> Callable[[bytes], bytes]:
        def fail(_: bytes) -> bytes:
            raise TimeoutError("the signer did not answer")

        return fail


def agent_case(
    name: str,
    what: str,
    steps: List[Tuple[Any, ...]],
    *,
    k: Optional[Key] = None,
    session_id: str = "",
    audience: Any = "vitals",
    predecessor: Any = "genesis",
    earlier: int = 2,
    state: Optional[Dict[str, Any]] = None,
    store: Optional[str] = None,
    store_text: Optional[str] = None,
) -> Dict[str, Any]:
    """One agent case: its inputs, then what the Python session gives for each step.

    `store` is None (no lineage file), "create" (a file made with the key),
    "missing" (a lineage folder without the file) or "file" (the file
    `store_text`, left by an earlier process)."""
    k = k or key("agent-1")
    audience = key("vitals-1").did if audience == "vitals" else audience
    session_id = session_id or sid(1)
    inputs: List[Dict[str, Any]] = []
    for step in steps:
        do, rest = step[0], step[1:]
        if do == "record":
            # A record with calls says when they were made: the digest's lastCallAt.
            when = {"now": iso(rest[2] if len(rest) > 2 else T0)} if rest[1] else {}
            inputs.append(dict({"do": do, "actions": rest[0], "calls": rest[1]}, **when))
        elif do in ("build", "resend", "buildFails", "openingResend"):
            inputs.append({"do": do, "now": iso(rest[0])})
        elif do == "newSession":
            inputs.append(
                dict(
                    {"do": do, "sessionId": rest[0]},
                    **({"follow": rest[1]} if len(rest) > 1 else {}),
                )
            )
        elif do in ("follow", "confirm"):
            inputs.append({"do": do, "sessionId": rest[0]})
        elif do in ("dropAudience", "adoptAudience"):
            inputs.append({"do": do, "audience": rest[0]})
        elif do == "authorityState":
            inputs.append({"do": do, "state": rest[0]})
        else:
            raise ValueError(do)
    case: Dict[str, Any] = {
        "name": name,
        "what": what,
        "agent": {
            "key": k.name,
            "did": k.did,
            "sessionId": session_id,
            "audience": audience,
            "predecessor": None if store is not None else predecessor,
            "earlierReveals": earlier,
            "authorityState": state,
            "postQuantum": False,
        },
        "lineageStore": store,
    }
    if store == "file":
        case["lineageFileAtStart"] = store_text
    secrets, played = play_agent(dict(case, steps=inputs))
    case["secrets"] = secrets
    case["steps"] = [dict(i, **p) for i, p in zip(inputs, played)]
    return case


def play_agent(
    case: Dict[str, Any], secrets: Optional[List[str]] = None
) -> Tuple[List[str], List[Dict[str, Any]]]:
    """Run one agent case from what its JSON says. With `secrets`, the canary
    secrets are those, in order; without, they are made and returned.
    Returns the secrets and, for each step, what it gave."""
    from vouch.heartbeat.canary import _decode, _encode
    from vouch.heartbeat.lineage import AgentLineageStore
    from vouch.heartbeat.session import HeartbeatError, HeartbeatSession
    from vouch.timefmt import parse_protocol_time

    spec = case["agent"]
    k = key(spec["key"])
    made: List[str] = []
    given = list(secrets) if secrets is not None else None

    def secret(size: int) -> bytes:
        if given is not None:
            raw = _decode(given[len(made)])
        else:
            label = f"canary:{k.name}:{spec['sessionId']}:{len(made)}"
            raw = hashlib.sha256(label.encode()).digest()[:size]
        made.append(_encode(raw))
        return raw

    store = case["lineageStore"]
    out: List[Dict[str, Any]] = []
    with tempfile.TemporaryDirectory() as folder, mock.patch("os.urandom", side_effect=secret):
        lineage = None
        path = os.path.join(folder, hashlib.sha256(k.did.encode()).hexdigest()[:32] + ".json")
        if store == "file":
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(case.get("lineageFileAtStart") or "")
        if store is not None:
            lineage = AgentLineageStore(k.did, folder, create=(store == "create"))
        session = HeartbeatSession(
            subject_did=k.did,
            session_id=spec["sessionId"],
            signer=k.signer,
            audience=spec["audience"],
            predecessor=spec["predecessor"],
            earlier_reveals=spec["earlierReveals"],
            authority_state=spec["authorityState"],
            lineage_store=lineage,
            post_quantum=spec["postQuantum"],
        )
        for step in case["steps"]:
            do = step["do"]
            now = parse_protocol_time(step["now"]) if "now" in step else None
            got: Dict[str, Any] = {}
            try:
                if do == "record":
                    if now is not None:
                        CLOCK.now = now
                    for action in step["actions"]:
                        session.record_action(action.encode("utf-8"))
                    for call in step["calls"]:
                        session.collector.record_api_call(
                            call["endpoint"],
                            tokens=call.get("tokens", 0),
                            resource=call.get("resource"),
                        )
                    out.append(got)
                    continue
                if do == "build":
                    got["expect"] = {"request": session.build_request(now=now).to_dict()}
                elif do == "resend":
                    got["expect"] = {"request": session.retry_request(now=now).to_dict()}
                elif do == "buildFails":
                    good = session.signer
                    session.signer = _FailingSigner(k)
                    try:
                        session.build_request(now=now)
                        got["expect"] = {"error": False}
                    except Exception:  # noqa: BLE001 - the failure is the case
                        got["expect"] = {"error": True}
                    finally:
                        session.signer = good
                elif do == "openingResend":
                    again = session.take_opening_resend(now=now)
                    got["expect"] = {"request": again.to_dict() if again else None}
                elif do == "newSession":
                    with mock.patch("uuid.uuid4", return_value=uuid.UUID(step["sessionId"][9:])):
                        session.start_new_session(follow=step.get("follow"))
                    got["expect"] = {"sessionId": session.session_id}
                elif do == "follow":
                    session.follow(step["sessionId"])
                    got["expect"] = {"error": False}
                elif do == "dropAudience":
                    got["expect"] = {"changed": session.drop_audience(step["audience"])}
                elif do == "adoptAudience":
                    got["expect"] = {"changed": session.adopt_audience(step["audience"])}
                elif do == "authorityState":
                    session.set_authority_state(step["state"])
                    got["expect"] = {"error": False}
                elif do == "confirm":
                    session.confirm_opening(step["sessionId"])
                    got["expect"] = {"error": False}
                else:
                    raise ValueError(do)
            except HeartbeatError as e:
                got["expect"] = {"error": True, "message": str(e)}
            if lineage is not None:
                if os.path.exists(path):
                    with open(path, encoding="utf-8") as handle:
                        got["lineageFile"] = handle.read()
                else:
                    got["lineageFile"] = None
            got["intervalIndex"] = session.interval_index
            out.append(got)
        if lineage is not None:
            lineage.close()
    return made, out


def agent_cases() -> List[Dict[str, Any]]:
    a, b = key("agent-1"), key("agent-2")
    val, val2 = key("vitals-1"), key("vitals-2")
    auth = key("authority-1")
    call = {
        "endpoint": "https://api.example.com/orders",
        "tokens": 120,
        "resource": "order:1",
    }
    rec = ("record", ["read:order/1", "write:order/1"], [call])
    out = []
    out.append(
        agent_case(
            "opening",
            "A session's first heartbeat: no reveal, the predecessor "
            "it follows, the actions and the digest.",
            [rec, ("build", at(0))],
        )
    )
    out.append(
        agent_case(
            "three_beats",
            "Each heartbeat reveals the secret the one before it "
            "promised, and carries the earlier reveals.",
            [rec, ("build", at(0)), rec, ("build", at(60)), ("build", at(120)), ("build", at(180))],
        )
    )
    for n in (0, 1, 3):
        out.append(
            agent_case(
                f"earlier_reveals_{n}",
                f"With earlierReveals {n}.",
                [("build", at(60 * i)) for i in range(5)],
                earlier=n,
            )
        )
    out.append(
        agent_case(
            "resend_dated_later",
            "A resend is the same heartbeat, dated at "
            "least one second after the last send, whatever the clock says.",
            [
                rec,
                ("build", at(0)),
                ("build", at(60)),
                ("resend", at(60)),
                ("resend", at(100)),
                ("resend", at(50)),
                rec,
                ("build", at(70)),
            ],
        )
    )
    out.append(
        agent_case(
            "clock_goes_back",
            "A heartbeat is never dated before the one sent last.",
            [("build", at(120)), ("build", at(100)), ("build", at(130))],
        )
    )
    out.append(
        agent_case(
            "resend_before_any_build",
            "There is nothing to send again before the first build.",
            [("resend", at(0))],
        )
    )
    out.append(
        agent_case(
            "signer_fails",
            "A build whose signing fails changes nothing: the "
            "same interval comes next, and the secret made for it is never "
            "revealed.",
            [
                rec,
                ("build", at(0)),
                rec,
                ("buildFails", at(60)),
                ("build", at(61)),
                ("build", at(120)),
            ],
        )
    )
    out.append(
        agent_case(
            "new_session",
            "A new session: a fresh chain at interval 0, an "
            "opening that names the session before, and that opening beside it.",
            [
                ("build", at(0)),
                ("build", at(60)),
                rec,
                ("newSession", sid(2)),
                ("build", at(70)),
                ("build", at(130)),
                ("newSession", sid(3)),
                ("build", at(140)),
            ],
        )
    )
    out.append(
        agent_case(
            "new_session_follows_other",
            "A new session that follows a session a vitals service named.",
            [("build", at(0)), ("newSession", sid(7), sid(5)), ("build", at(10))],
        )
    )
    out.append(
        agent_case(
            "follow_before_first",
            "Following a session is possible only before the first heartbeat.",
            [("follow", sid(9)), ("build", at(0)), ("follow", sid(8))],
            predecessor=None,
        )
    )
    out.append(
        agent_case(
            "no_predecessor",
            "An agent whose history is not known names no predecessor.",
            [("build", at(0))],
            predecessor=None,
        )
    )
    out.append(
        agent_case(
            "no_audience",
            "Without an audience the heartbeat names none.",
            [("build", at(0))],
            audience=None,
        )
    )
    out.append(
        agent_case(
            "audience_list",
            "A quorum's members, all named.",
            [("build", at(0))],
            audience=sorted([val.did, val2.did]),
        )
    )
    out.append(
        agent_case(
            "drop_audience",
            "The audience is dropped and adopted back. Each resend names the "
            "session's audience as it is when the resend is made.",
            [
                ("build", at(0)),
                ("dropAudience", val2.did),
                ("dropAudience", val.did),
                ("resend", at(1)),
                ("adoptAudience", val.did),
                ("adoptAudience", val2.did),
                ("resend", at(2)),
                ("build", at(60)),
            ],
        )
    )
    full = authority_state(auth, a.did, 3, number=40)
    newer = authority_state(auth, a.did, 4, number=41)
    out.append(
        agent_case(
            "authority_state",
            "The digest of the authority state is signed; the state rides beside the body.",
            [
                ("build", at(0)),
                ("authorityState", newer),
                ("build", at(60)),
                ("authorityState", authority_state(auth, b.did, 1, number=42)),
            ],
            state=full,
        )
    )
    many = {"endpoint": "e", "tokens": 1}
    out.append(
        agent_case(
            "digest",
            "The digest counts calls, tokens and resources, and says when the last call was.",
            [
                (
                    "record",
                    [],
                    [dict(call, resource=f"r:{i % 3}") for i in range(7)] + [many],
                    at(-5),
                ),
                ("build", at(0)),
                ("build", at(60)),
            ],
        )
    )
    out.append(
        agent_case(
            "many_actions",
            "Every action recorded goes into the next heartbeat, in order.",
            [("record", [f"act:{i}" for i in range(40)], []), ("build", at(0))],
        )
    )
    for count, builds in ((120, 2), (12_000, 3)):
        out.append(
            agent_case(
                f"opening_fits_{count}_actions",
                f"{count} actions wait before a session's first heartbeat. Each heartbeat, "
                "the first one too, takes at most 10,000, the oldest first, until none wait.",
                [("record", [f"act:{i}" for i in range(count)], [call])]
                + [("build", at(60 * i)) for i in range(builds)],
            )
        )
    later = ("record", ["read:order/2", "write:order/3"], [dict(call, resource="order:2")])
    last = ("record", ["read:order/4"], [dict(call, resource="order:4")], at(30))
    out.append(
        agent_case(
            "new_session_carries_waiting_heartbeat",
            "A heartbeat no vitals service took is followed by a new session. Its actions and "
            "its counts go into the new session's first heartbeat, before what was "
            "recorded since.",
            [
                rec,
                ("build", at(0)),
                ("confirm", sid(1)),
                later,
                ("build", at(60)),
                last,
                ("newSession", sid(2)),
                ("build", at(70)),
            ],
        )
    )
    out.append(
        agent_case(
            "new_session_after_accepted_heartbeat",
            "A heartbeat a vitals service took is settled: a new session after it reports only "
            "what was recorded since.",
            [
                rec,
                ("build", at(0)),
                later,
                ("build", at(60)),
                ("confirm", sid(1)),
                last,
                ("newSession", sid(2)),
                ("build", at(70)),
            ],
        )
    )
    out.append(
        agent_case(
            "lineage_file",
            "With a lineage file made with the key: the opening "
            "is written before it is sent, and a vitals service's yes confirms it.",
            [
                rec,
                ("build", at(0)),
                ("build", at(60)),
                ("confirm", sid(1)),
                ("newSession", sid(2)),
                ("build", at(70)),
                ("confirm", sid(2)),
            ],
            store="create",
        )
    )
    left = agent_case("lineage_file_left", "", [("build", at(0))], store="create")
    pending = left["steps"][-1]["lineageFile"]
    out.append(
        agent_case(
            "restart_with_pending_opening",
            "A new process finds an opening "
            "no vitals service confirmed: it sends it again once, dated later, and its "
            "own session follows it.",
            [("openingResend", at(30)), ("openingResend", at(31)), ("build", at(32))],
            session_id=sid(2),
            store="file",
            store_text=pending,
        )
    )
    ahead = agent_case("lineage_file_ahead", "", [("build", at(86400))], store="create")
    out.append(
        agent_case(
            "restart_with_opening_dated_ahead",
            "A new process finds an opening no vitals service confirmed, dated a day ahead of "
            "its clock. It sends it again dated by its clock, and its own session follows "
            "it.",
            [("openingResend", at(30)), ("build", at(31))],
            session_id=sid(2),
            store="file",
            store_text=ahead["steps"][-1]["lineageFile"],
        )
    )
    confirmed = agent_case(
        "lineage_file_confirmed", "", [("build", at(0)), ("confirm", sid(1))], store="create"
    )
    out.append(
        agent_case(
            "restart_after_confirm",
            "A new process whose last opening was "
            "confirmed follows it, with nothing to send again.",
            [("openingResend", at(30)), ("build", at(31))],
            session_id=sid(2),
            store="file",
            store_text=confirmed["steps"][-1]["lineageFile"],
        )
    )
    out.append(
        agent_case(
            "lineage_unknown",
            "No lineage file: the history is not known, and the opening names no predecessor.",
            [("build", at(0))],
            store="missing",
        )
    )
    return out


def build_agent_vector() -> Tuple[str, List[Dict[str, Any]]]:
    with pinned():
        cases = agent_cases()
    return (
        "What an agent signs and sends, step by step: the canary secrets it makes, the exact "
        "signed heartbeat of each build and resend, and its lineage file after each step.",
        cases,
    )


# ---------------------------------------------------------------------------
# Writing the files
# ---------------------------------------------------------------------------


def _run_scripts(make: Callable[[], List[Script]]) -> List[Dict[str, Any]]:
    with pinned():
        scripts = make()
    cases = []
    for script in scripts:
        with pinned():
            CLOCK.now = T0
            cases.append(script.run())
    return cases


def build_vitals_vector() -> Tuple[str, List[Dict[str, Any]]]:
    return (
        "One heartbeat in, one answer out: what a vitals service says to each heartbeat of a "
        "script, the session it keeps after it, and its lineage records.",
        _run_scripts(vitals_scripts),
    )


def build_vitals_random() -> Tuple[str, List[Dict[str, Any]]]:
    return (
        "Random walks of one agent and one vitals service, made from a fixed seed: beats on "
        "time and late, beats never sent, resends, replays, wrong reveals and clocks that "
        "are off. The same form as vector.json.",
        _run_scripts(random_scripts),
    )


def both_scripts() -> List[Script]:
    """Heartbeats with both signatures, and what is refused of them."""
    from vouch.crypto.data_integrity_hybrid import generate_mldsa_keypair
    from vouch.crypto.multikey import encode_mldsa_public
    from vouch.crypto.record_proofs import sign_record

    val, a = key("vitals-1"), key("agent-1")
    web = key("agent-web", "did:web:agent.example.com")
    signers = {a.did: _both_signer(a), web.did: _both_signer(web)}
    mldsa = {did: s.public_key_mldsa_multikey() for did, s in signers.items()}
    other = encode_mldsa_public(generate_mldsa_keypair()[0])
    session_mldsa = encode_mldsa_public(generate_mldsa_keypair()[0])
    base = {"did": val.did, "requirePostQuantum": True}
    known = {a.did: {"mldsa": mldsa[a.did]}}

    def both(body: Dict[str, Any], **changes: Any) -> Dict[str, Any]:
        from vouch.heartbeat.lineage import SIDECAR_FIELDS
        from vouch.timefmt import parse_protocol_time

        out = edited(body, **changes)
        unsigned = {k: v for k, v in out.items() if k != "proof" and k not in SIDECAR_FIELDS}
        signed = sign_record(
            signers[out["subject_did"]], unsigned, created=parse_protocol_time(out["issued_at"])
        )
        out["proof"] = signed["proof"]
        return out

    def beats(k: Key = a, n: int = 1, count: int = 1, **kw: Any) -> List[Dict[str, Any]]:
        g = Agent(k, sid(n), audience=val.did, **kw)
        return [g.beat(at(60 * i)) for i in range(count)]

    out: List[Script] = []

    def one(name: str, what: str, *requests: Any, settings: Any = None, keys: Any = None) -> None:
        s = Script(
            name, what, dict(base, **(settings or {})), agent_keys=known if keys is None else keys
        )
        for i, request in enumerate(requests):
            s.heartbeat(at(60 * i), request)
        out.append(s)

    h0, h1 = beats(count=2)
    b0, b1 = both(h0), both(h1)
    one("both_signatures_accepted", "Each heartbeat carries both signatures.", b0, b1)
    one("one_signature_refused", "A heartbeat with the Ed25519 signature alone.", h0)
    one(
        "no_mldsa_key",
        "The agent's ML-DSA key is not known, so nothing is checked in its place.",
        b0,
        keys={},
    )
    one(
        "another_mldsa_key",
        "The ML-DSA key known for the agent is another one.",
        b0,
        keys={a.did: {"mldsa": other}},
    )
    one(
        "one_signature_read_by_choice",
        "With requirePostQuantum false the Ed25519 signature is enough, and the second is not looked at.",
        b0,
        h1,
        settings={"requirePostQuantum": False},
        keys={},
    )
    stripped = dict(b0, proof=b0["proof"][0])
    one("second_signature_taken_off", "The ML-DSA proof was taken off on the way.", stripped)
    one(
        "first_signature_taken_off",
        "The Ed25519 proof was taken off on the way.",
        dict(b0, proof=[b0["proof"][1]]),
    )
    one(
        "one_signature_twice",
        "The same Ed25519 proof twice is not two signatures.",
        dict(b0, proof=[b0["proof"][0]] * 2),
    )
    one(
        "signatures_of_two_heartbeats",
        "The ML-DSA proof is of another heartbeat.",
        dict(b0, proof=[b0["proof"][0], b1["proof"][1]]),
    )
    one(
        "changed_after_signing",
        "A member was changed after both signatures.",
        dict(b0, canaryCommitment=b1["canaryCommitment"]),
    )
    w0 = both(beats(web)[0])
    pin = {"ed25519": web.multikey, "mldsa": mldsa[web.did]}
    one(
        "did_web_agent_with_both_keys",
        "The keys of a did:web agent come from outside its DID.",
        w0,
        settings={"agents": [web.did]},
        keys={web.did: pin},
    )
    session = {"sessionKey": key("session-1").multikey}
    named = both(h0, sessionMldsaKey=session_mldsa, **session)
    one("session_with_both_keys", "The opening names both keys of the session.", named, b1)
    one(
        "session_with_one_key",
        "The opening names the session's Ed25519 key alone. The heartbeat is accepted; a job pass is not given.",
        both(h0, **session),
    )
    one(
        "session_mldsa_key_alone",
        "sessionMldsaKey comes beside a sessionKey.",
        both(h0, sessionMldsaKey=session_mldsa),
    )
    one(
        "session_mldsa_key_later",
        "Only a session's first heartbeat names its session keys.",
        b0,
        both(h1, sessionMldsaKey=session_mldsa, **session),
    )
    one(
        "session_mldsa_key_malformed",
        "sessionMldsaKey is not an ML-DSA Multikey.",
        both(h0, sessionMldsaKey=session["sessionKey"], **session),
    )
    # Two sessions that follow the same one: the proof holds both openings.
    second = both(beats(n=2, predecessor=predecessor_of(1))[0])
    third = both(beats(n=3, predecessor=predecessor_of(1))[0])
    one(
        "two_successors_freeze",
        "Two sessions follow the same one, so the key is held twice.",
        b0,
        second,
        third,
    )
    # A session whose opening was missed comes with that opening beside it.
    chained = both(beats(n=3, predecessor=predecessor_of(2))[0])
    one(
        "missed_opening_beside_it",
        "The opening between them has both signatures.",
        b0,
        dict(chained, lineage=[second]),
        settings={"sessionLineage": "enforce"},
    )
    weak = dict(second, proof=second["proof"][0])
    one(
        "missed_opening_with_one_signature",
        "The opening between them has one signature, so it does not count.",
        b0,
        dict(chained, lineage=[weak]),
        settings={"sessionLineage": "enforce"},
    )
    return out


def predecessor_of(n: int) -> Any:
    """How an opening names session `n` as the one it follows."""
    return {"session": sid(n)}


def build_both_vector() -> Tuple[str, List[Dict[str, Any]]]:
    return (
        "Heartbeats with both signatures, Ed25519 and ML-DSA, and what is refused of them. The "
        "same form as vector.json; agentKeys holds each agent's keys, as a policy pins them.",
        _run_scripts(both_scripts),
    )


def serialize(vector: Dict[str, Any]) -> str:
    """The vector as text: one case on each line, so a change shows as one line."""
    head = {k: v for k, v in vector.items() if k != "cases"}
    lines = ["{"]
    for name, value in head.items():
        lines.append(f" {json.dumps(name)}: {json.dumps(value, ensure_ascii=False)},")
    items = vector["cases"]
    lines.append(' "cases": [')
    for i, item in enumerate(items):
        comma = "," if i + 1 < len(items) else ""
        lines.append("  " + json.dumps(item, ensure_ascii=False, separators=(",", ":")) + comma)
    lines.append(" ]")
    lines.append("}")
    return "\n".join(lines) + "\n"


Builder = Callable[[], Tuple[str, List[Dict[str, Any]]]]
FILES: List[Tuple[str, Builder]] = [
    ("heartbeat-vitals/vector.json", build_vitals_vector),
    ("heartbeat-vitals/random.json", build_vitals_random),
    ("heartbeat-files/vector.json", build_files_vector),
    ("heartbeat-store/cases.json", build_store_cases),
    ("heartbeat-routes/vector.json", build_routes_vector),
    ("heartbeat-agent/vector.json", build_agent_vector),
    ("conformance-receipt/vector.json", build_receipt_vector),
]


#: Made on request only: its ML-DSA keys and signatures differ each run.
BOTH_FILE = "heartbeat-vitals/both-signatures.json"


def replay_problems(path: str) -> List[str]:
    """The cases of a vitals vector that this code answers in another way."""
    vector = json.loads((VECTORS / path).read_text(encoding="utf-8"))
    out = []
    from vouch.timefmt import parse_protocol_time

    for case in vector["cases"]:
        with pinned(), vitals_of(case) as (vitals, _):
            for step in case["steps"]:
                CLOCK.now = parse_protocol_time(step["now"])
                got = json.loads(json.dumps(_run_event(vitals, step["event"])))
                if got != {k: step[k] for k in ("expect", "session", "lineage") if k in step}:
                    out.append(case["name"])
                    break
    return out


def build(path: str, builder: Builder) -> Dict[str, Any]:
    _KEYS.clear()
    CLOCK.now = T0
    description, cases = builder()
    names = [c["name"] for c in cases]
    assert len(names) == len(set(names)), f"{path}: case names repeat"
    return {
        "description": description,
        "made": "scripts/gen_heartbeat_vectors.py, from the Python reference",
        "version": 1,
        "keys": {k.name: k.table() for k in sorted(_KEYS.values(), key=lambda k: k.name)},
        "cases": cases,
    }


def _digest_line(path: str, case: Dict[str, Any]) -> str:
    text = json.dumps(case, sort_keys=True, separators=(",", ":"))
    return f"{path} {case['name']} {hashlib.sha256(text.encode()).hexdigest()[:16]}"


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--check", action="store_true", help="fail when a file is out of date")
    parser.add_argument("--digests", action="store_true", help="print one line for each case")
    parser.add_argument("--only", help="make the files whose path starts with this only")
    args = parser.parse_args(argv)
    stale = []
    if args.only and args.only.startswith(BOTH_FILE[:-5]) and not (args.check or args.digests):
        vector = build(BOTH_FILE, build_both_vector)
        (VECTORS / BOTH_FILE).write_text(serialize(vector), encoding="utf-8")
        print(f"wrote test-vectors/{BOTH_FILE}: {len(vector['cases'])} cases")
        return 0
    if args.check and replay_problems(BOTH_FILE):
        stale.append(BOTH_FILE)
    for path, builder in FILES:
        if args.only and not path.startswith(args.only):
            continue
        vector = build(path, builder)
        if args.digests:
            for case in vector["cases"]:
                print(_digest_line(path, case))
            continue
        target = VECTORS / path
        text = serialize(vector)
        if args.check:
            if not target.exists() or target.read_text(encoding="utf-8") != text:
                stale.append(path)
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
        print(f"wrote test-vectors/{path}: {len(vector['cases'])} cases, {len(text)} bytes")
    if stale:
        print("out of date: " + ", ".join(stale))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
