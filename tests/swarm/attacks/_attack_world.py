"""One small world for the swarm attack tests: an owner, a lead, a vitals
service counting over real HTTP, and guards that count there.

Everything here is the real code: the real core checks, the real vitals app
served by uvicorn on a loopback port, real signatures. Nothing stands in for
a check. An attack test changes one thing an attacker controls and shows the
real check refuses it.
"""

from __future__ import annotations

import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

TARGET = "acme-dev"
LOOKUP_LIMIT = 20

#: The card the tests sign: free reads and tests, 20 different customers, one
#: email to Asha, and deploy only with the owner's yes.
BODY: Dict[str, Any] = {
    "title": "Fix the login bug, look up 20 customers, email Asha",
    "endsIn": 3600,
    "lines": [
        {"action": "read_file", "where": {"path": {"within": "acme-app/"}}},
        {"action": "run_tests"},
        {"action": "crm_lookup", "different": "customer_id", "max": LOOKUP_LIMIT},
        {"action": "send_email", "max": 1, "where": {"to": {"value": "asha@acme.com"}}},
        {"action": "deploy", "ask": True},
    ],
}
ACTIONS = ("read_file", "run_tests", "crm_lookup", "send_email", "deploy")


def identity() -> Any:
    from vouch import AgentIdentity

    return AgentIdentity(persist=False)


def seed_of(who: Any) -> str:
    """The 32-byte Ed25519 seed of an identity, as hex (what the core's
    signing rules take)."""
    signer = getattr(who, "_signer", who)
    return signer._raw_priv.private_bytes_raw().hex()


def now_text(moment: Optional[datetime] = None) -> str:
    from vouch.job._rules import now_text as text

    return text(moment)


def card_id(card: Dict[str, Any]) -> str:
    from vouch.job._rules import card_id_of

    return card_id_of(card["credentialSubject"]["intent"]["resource"])


def card_digest(card: Dict[str, Any]) -> str:
    from vouch.job._rules import rule

    return rule("job.lines", card=dict(card))["cardDigest"]


def sign_call(
    who: Any,
    chain: Any,
    card: Dict[str, Any],
    action: str,
    arguments: Dict[str, Any],
    *,
    valid_seconds: Optional[int] = None,
) -> Dict[str, Any]:
    """A call under ``card``, signed by ``who`` with its chain of grants."""
    from vouch.job._rules import call_resource

    signer = getattr(who, "_signer", who)
    return signer.sign(
        action=action,
        target=TARGET,
        resource=call_resource(card_id(card), arguments),
        parent_credential=chain,
        valid_seconds=valid_seconds,
    )


def rules_for(owner_did: str) -> Any:
    from vouch.policy import Rules

    rules = Rules(target=TARGET, roots=[owner_did])
    for action in ACTIONS + ("payroll", "wire_money"):
        rules = rules.allow(action, resource="job:*/*")
    return rules


def check(
    guard: Any, credential: Dict[str, Any], action: str, arguments: Dict[str, Any], **extra: Any
) -> Any:
    from vouch.guard import Call

    resource = credential["credentialSubject"]["intent"]["resource"]
    return guard.check(
        credential, Call(action=action, resource=resource, arguments=arguments, **extra)
    )


class Served:
    """A FastAPI app served by uvicorn on a loopback port, on a thread."""

    def __init__(self, app: Any) -> None:
        self.app = app
        self._server: Any = None
        self._thread: Optional[threading.Thread] = None
        self.port = 0

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def start(self) -> "Served":
        import uvicorn

        config = uvicorn.Config(self.app, host="127.0.0.1", port=self.port, log_level="error")
        self._server = uvicorn.Server(config)
        self._thread = threading.Thread(target=self._server.run, daemon=True)
        self._thread.start()
        for _ in range(400):
            if self._server.started:
                break
            time.sleep(0.025)
        if not self._server.started:
            raise RuntimeError("the app did not start")
        self.port = self._server.servers[0].sockets[0].getsockname()[1]
        return self

    def stop(self) -> None:
        if self._server is not None:
            self._server.should_exit = True
            assert self._thread is not None
            self._thread.join(10)
            self._server = None


class World:
    """An owner, a lead under one card, and a vitals service counting it.

    Args:
      body: the card body.
      counter_clock: the vitals service's clock. Default: the real one.
      revocation: the counter's revocation registry.
      held: the counter's "holds its data folder" answer.
    """

    def __init__(
        self,
        body: Optional[Dict[str, Any]] = None,
        *,
        counter_clock: Optional[Callable[[], datetime]] = None,
        revocation: Any = None,
        held: Optional[Callable[[], bool]] = None,
    ) -> None:
        from vouch.heartbeat.vitals import HeartbeatVitals
        from vouch.job import MemoryJobStore
        from vouch.job._rules import issue_card
        from vouch.servers.vitals.count import VitalsCounter
        from vouch.servers.vitals.server import create_vitals_app

        self.owner = identity()
        self.lead = identity()
        self.vitals = identity()
        self.store = MemoryJobStore()
        self.counter = VitalsCounter(
            self.store,
            signer=self.vitals._signer,
            owners=[self.owner.did],
            clock=counter_clock,
            held=held,
            revocation=revocation,
        )
        self.coordinator = HeartbeatVitals(
            key_resolver=lambda did: None, vitals_did=self.vitals.did
        )
        self.app = create_vitals_app(
            coordinator=self.coordinator, signer=self.vitals._signer, counter=self.counter
        )
        self.card = issue_card(
            self.owner, self.lead.did, body or BODY, store_id=self.store.store_id, target=TARGET
        )
        self.served = Served(self.app)
        self.guards: List[Any] = []

    def __enter__(self) -> "World":
        self.served.start()
        return self

    def __exit__(self, *exc: Any) -> None:
        self.served.stop()

    @property
    def url(self) -> str:
        return self.served.url

    def job_store(
        self, url: Optional[str] = None, vitals: Optional[str] = None, timeout: float = 2.0
    ) -> Any:
        from vouch.job.vitals import VitalsJobStore

        return VitalsJobStore(
            url or self.url,
            vitals=vitals or self.vitals.did,
            store_id=self.store.store_id,
            timeout=timeout,
        )

    def guard(self, *, clock: Optional[Callable[[], datetime]] = None, store: Any = None) -> Any:
        """A guard on a server of its own: its own replay store, counting at
        this world's vitals service."""
        from vouch import Guard
        from vouch.replay import MemoryNonceTracker

        guard = Guard(
            rules_for(self.owner.did),
            job_store=store if store is not None else self.job_store(),
            clock=clock,
            replay_store=MemoryNonceTracker(),
            audit=False,
        )
        self.guards.append(guard)
        return guard

    def helper(
        self, actions: Sequence[str] = ("read_file", "run_tests", "crm_lookup")
    ) -> Tuple[Any, Any]:
        """A helper the lead makes: its identity and its chain under the card."""
        from vouch.delegation.grants import grant_chain

        helper = identity()
        grant = self.lead.delegate(
            to=helper.did, action=list(actions), parent_credential=[self.card], valid_seconds=3000
        )
        return helper, grant_chain([self.card], grant)

    def counts(self) -> int:
        return sum(line["n"] for line in self.store.read()["lines"])

    def post(self, path: str, body: Any) -> Tuple[int, Dict[str, Any]]:
        """POST ``body`` as JSON to the vitals service: (status, reply)."""
        import json
        import urllib.error
        import urllib.request

        data = json.dumps(body).encode("utf-8")
        request = urllib.request.Request(
            self.url + path, data=data, headers={"Content-Type": "application/json"}, method="POST"
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(request, timeout=10) as response:
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as e:
            raw = e.read()
            e.close()
            try:
                return e.code, json.loads(raw)
            except ValueError:
                return e.code, {"raw": raw.decode("utf-8", "replace")}


# -- job passes and session proofs (vitals cards) -----------------------------


def vitals_body(vitals_did: str, **more: Any) -> Dict[str, Any]:
    body = dict(BODY, vitals=vitals_did)
    body.update(more)
    return body


def job_pass(
    vitals: Any,
    subject_did: str,
    session_key: str,
    digest: str,
    *,
    start: datetime,
    seconds: int = 30,
    issuer_did: Optional[str] = None,
) -> Dict[str, Any]:
    """A job pass as a vitals service writes one (the shape of
    test-vectors/job/job-pass.json), signed with ``vitals``' key."""
    from vouch.crypto import data_integrity

    issuer = issuer_did or vitals.did
    unsigned: Dict[str, Any] = {
        "@context": [
            "https://www.w3.org/ns/credentials/v2",
            "https://vouch-protocol.com/contexts/v1",
        ],
        "id": "urn:uuid:00000000-0000-4000-8000-0000000000ab",
        "type": ["VerifiableCredential", "LivePass"],
        "issuer": [issuer],
        "validFrom": now_text(start),
        "validUntil": now_text(start + timedelta(seconds=seconds)),
        "credentialSubject": {
            "id": subject_did,
            "decayLambda": 0.0,
            "initialTrust": 1.0,
            "maxTtl": 3600,
            "scope": ["agent_actions"],
            "sessionId": "urn:uuid:s",
            "sessionKey": session_key,
            "job": digest,
        },
    }
    vm = f"{vitals.did}#{vitals.did.split(':')[-1]}"
    proof = data_integrity.build_proof(
        unsigned, vitals._signer._raw_priv, vm, created=start.replace(microsecond=0)
    )
    return dict(unsigned, proof=proof)


class Session:
    """An agent's running session: a fresh session seed in memory, and the
    key it names."""

    def __init__(self) -> None:
        import os

        from vouch.job._rules import session_key

        self.seed = os.urandom(32)
        self.key = session_key(self.seed)

    def prove(self, credential: Dict[str, Any], at: datetime) -> Dict[str, Any]:
        from vouch.job._rules import session_proof

        return session_proof(credential, self.seed, now_text(at))


class VitalsCardWorld:
    """A card counted at a vitals service (``countedAt.vitals``), checked by
    a guard whose store is that vitals service's own count (a memory store
    with the vitals DID as its id), so the whole guard loop runs: the session
    step with its job pass and session proof, then the count."""

    def __init__(self, **more: Any) -> None:
        from vouch import Guard
        from vouch.job import MemoryJobStore
        from vouch.job._rules import issue_card
        from vouch.replay import MemoryNonceTracker

        self.now = datetime.now(timezone.utc).replace(microsecond=0)
        self.owner = identity()
        self.lead = identity()
        self.vitals = identity()
        self.store = MemoryJobStore(store_id=self.vitals.did)
        self.card = issue_card(
            self.owner,
            self.lead.did,
            vitals_body(self.vitals.did, **more),
            store_id=MemoryJobStore().store_id,
            target=TARGET,
        )
        self.digest = card_digest(self.card)
        self.session = Session()
        self.guard = Guard(
            rules_for(self.owner.did),
            job_store=self.store,
            clock=lambda: self.now,
            replay_store=MemoryNonceTracker(),
            audit=False,
        )

    def pass_for(self, who: Any, session: Optional[Session] = None, **kw: Any) -> Dict[str, Any]:
        start = kw.pop("start", self.now - timedelta(seconds=5))
        digest = kw.pop("digest", self.digest)
        vitals = kw.pop("vitals", self.vitals)
        return job_pass(vitals, who.did, (session or self.session).key, digest, start=start, **kw)

    def call(
        self,
        who: Any,
        chain: Any,
        action: str,
        arguments: Dict[str, Any],
        *,
        live_pass: Any = "mine",
        proof_by: Any = "mine",
        proof_at: Optional[datetime] = None,
    ) -> Any:
        credential = sign_call(who, chain, self.card, action, arguments)
        if live_pass == "mine":
            live_pass = self.pass_for(who)
        if proof_by == "mine":
            proof_by = self.session
        proof = None if proof_by is None else proof_by.prove(credential, proof_at or self.now)
        return check(
            self.guard, credential, action, arguments, live_pass=live_pass, session_proof=proof
        )


def resign(
    credential: Dict[str, Any],
    who: Any,
    *,
    card: Dict[str, Any],
    action: Optional[str] = None,
    arguments: Optional[Dict[str, Any]] = None,
    change: Optional[Callable[[Dict[str, Any]], None]] = None,
) -> Dict[str, Any]:
    """What a thief holding ``who``'s key does: change a signed credential
    by hand and sign it again with that key, past every check the SDK makes
    before it signs. Every proof is made again with the key (Ed25519, and the
    ML-DSA proof too when the credential carries one and ``who`` has that key).
    """
    import copy

    from vouch.crypto import data_integrity
    from vouch.job._rules import call_resource

    doc = copy.deepcopy(credential)
    doc.pop("proof", None)
    intent = doc["credentialSubject"]["intent"]
    if action is not None:
        intent["action"] = action
    if arguments is not None:
        intent["resource"] = call_resource(card_id(card), arguments)
    if change is not None:
        change(doc)
    signer = getattr(who, "_signer", who)
    vm = f"{signer.get_did()}#{signer.get_did().split(':')[-1]}"
    proof = data_integrity.build_proof(doc, signer._raw_priv, vm)
    return dict(doc, proof=proof)


def resign_doc(
    doc: Dict[str, Any], who: Any, change: Optional[Callable[[Dict[str, Any]], None]] = None
) -> Dict[str, Any]:
    """A forger's copy of a signed document: changed by ``change`` if given,
    its proof made again with ``who``'s key (so it claims ``who`` signed it)."""
    import copy

    from vouch.crypto import data_integrity

    out = copy.deepcopy(doc)
    out.pop("proof", None)
    if change is not None:
        change(out)
    signer = getattr(who, "_signer", who)
    did = signer.get_did()
    out["proof"] = data_integrity.build_proof(out, signer._raw_priv, f"{did}#{did.split(':')[-1]}")
    return out
