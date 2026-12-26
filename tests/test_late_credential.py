"""A credential that ends while it is being checked is refused.

A check may fetch a DID document, a did:webvh log or a status list, or ask an
authority, and that takes time. Every test here moves a fake clock forward
while something is looked up, past the end of a credential that was already
used once, and then expects a refusal. Nothing touches the network.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, Optional

import pytest

import vouch
from _guard_kit import TARGET, allow_all, identity, policy
from vouch import Signer, timefmt
from vouch.credential import build_session_voucher, sign_session_voucher
from vouch.crypto import data_integrity, multikey
from vouch.delegation.grants import chain_links
from vouch.guard import Call, Guard
from vouch.guard._freshness import AuthorityFacts
from vouch.keys import generate_identity
from vouch.identity.fleet import enroll_device, verify_delegated_chain
from vouch.replay import MemoryNonceTracker, NonceTrackerInterface
from vouch.status.list import StatusList, build_status_list_entry
from vouch.verifier import REASON_REPLAYED, Verifier, remember_once

SKEW = 30
LIFE = 300
INTENT = {"action": "read_events", "target": TARGET, "resource": "calendar/work"}
CALL = Call(action="read_events", resource="calendar/work")
LATE = "the credential ended while it was being checked"
STATUS_URL = "https://company.example/status/agents"


class Clock:
    """A clock that only moves when told to."""

    def __init__(self) -> None:
        self.start = self.now = datetime.now(timezone.utc).replace(microsecond=0)

    def __call__(self) -> datetime:
        return self.now

    def at(self, seconds: float) -> None:
        self.now = self.start + timedelta(seconds=seconds)


class Slow:
    """Moves the clock to ``to`` seconds when it is asked, then answers."""

    def __init__(self, clock: Clock, answer: Any) -> None:
        self.clock, self.answer = clock, answer
        self.to: Optional[float] = None
        self.asked = 0

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        self.asked += 1
        if self.to is not None:
            self.clock.at(self.to)
        return self.answer(*args) if callable(self.answer) else self.answer


#: Two seconds before and one second after the last moment the credential counts.
BEFORE = LIFE + SKEW - 2
AFTER = LIFE + SKEW + 1
#: Past the time every replay store keeps a key: the credential's end plus the
#: largest clock skew any verifier may allow (120 seconds). A store has let go
#: of the key by then, so only the check after it answers can refuse.
FORGOTTEN = LIFE + 120 + 1


def document(signer: Signer) -> Dict[str, Any]:
    did = signer.did
    key = {
        "id": f"{did}#key-1",
        "type": "Multikey",
        "controller": did,
        "publicKeyMultibase": signer.get_public_key_multikey(),
    }
    return {"id": did, "verificationMethod": [key], "assertionMethod": [key["id"]]}


def webvh_agent() -> Signer:
    did = f"did:webvh:{'Qm' + 'a' * 44}:agent.example"
    return Signer(private_key=generate_identity().private_key_jwk, did=did)


def signed(signer: Signer, clock: Clock, **options: Any) -> Dict[str, Any]:
    options.setdefault("valid_seconds", LIFE)
    return signer.sign(dict(INTENT), valid_from=clock.start, **options)


def expiring_proof(signer: Signer, clock: Clock, seconds: int) -> Dict[str, Any]:
    """A call credential whose proof expires before the credential does."""
    body = {k: v for k, v in signed(signer, clock).items() if k != "proof"}
    proof = {
        "type": "DataIntegrityProof",
        "cryptosuite": "eddsa-jcs-2022",
        "created": timefmt.format_protocol_time(clock.start),
        "expires": timefmt.format_protocol_time(clock.start + timedelta(seconds=seconds)),
        "verificationMethod": signer.verification_method_id(),
        "proofPurpose": "assertionMethod",
    }
    signature = signer._raw_priv.sign(data_integrity.hash_data(body, proof))
    return {**body, "proof": {**proof, "proofValue": "z" + multikey._b58encode(signature)}}


def twice(
    clock: Clock, check: Callable[[], Any], slow: Slow, *, asks: bool = True, to: int = AFTER
) -> "tuple[Any, Any, Any]":
    """The answers for a first use, for the same credential again with the slow
    look-up running past its end (to ``to``), and for it again afterwards."""
    first = check()
    clock.at(BEFORE)
    slow.to, asked = to, slow.asked
    during = check()
    assert not asks or slow.asked > asked, "nothing was looked up"
    slow.to = None
    clock.at(to)
    return first, during, check()


def refused_late(decision: Any) -> None:
    assert decision.allowed is False, decision
    assert (decision.reason, decision.note) == ("credential did not verify", LATE), decision


# ---------------------------------------------------------------------------
# The guard
# ---------------------------------------------------------------------------


def the_guard(clock: Clock, trust: Dict[str, Any], **options: Any) -> Guard:
    sections = {
        name: options.pop(name) for name in ("checks", "freshness", "heartbeat") if name in options
    }
    sections.setdefault("checks", {"revocation": False})
    options.setdefault("replay_store", MemoryNonceTracker())
    return Guard(policy(trust, [allow_all()], **sections), clock=clock, **options)


@pytest.mark.parametrize("method", ["web", "webvh"])
def test_the_guard_when_the_did_document_is_slow(method):
    clock = Clock()
    agent = webvh_agent() if method == "webvh" else identity("agent.example")[1]
    fetch = Slow(clock, document(agent))
    g = the_guard(clock, {"issuers": [agent.did]}, did_fetch=fetch)
    credential = signed(agent, clock)
    first, during, after = twice(clock, lambda: g.check(credential, CALL), fetch)
    assert first.allowed, first
    refused_late(during)
    assert after.allowed is False


def test_the_guard_when_the_webvh_log_is_slow(monkeypatch):
    from vouch import verifier
    from vouch.did.web import DIDDocument

    clock = Clock()
    agent = webvh_agent()
    fetch = Slow(clock, DIDDocument.from_json(document(agent)))
    monkeypatch.setattr(verifier, "_fetch_document", fetch)
    g = the_guard(clock, {"issuers": [agent.did]})
    credential = signed(agent, clock)
    first, during, _ = twice(clock, lambda: g.check(credential, CALL), fetch)
    assert first.allowed, first
    refused_late(during)


class Company:
    """A root that granted the agent its calls, and publishes a status list."""

    def __init__(self, clock: Clock, *, grant_seconds: int = 3600, epoch: Any = None) -> None:
        self.did, self.signer = identity()
        self.agent_did, self.agent = identity()
        lists = StatusList(status_list_id=STATUS_URL)
        intent = {**INTENT, "delegatee": self.agent_did}
        if epoch is not None:
            intent["delegateeEpoch"] = epoch
        self.grant = self.signer.sign(
            intent,
            valid_from=clock.start,
            valid_seconds=grant_seconds,
            credential_status=build_status_list_entry(
                status_list_credential=STATUS_URL, status_list_index=lists.allocate_index()
            ),
        )
        self.published = self.signer.sign_status_list(lists)
        self.trust = {"roots": [self.did], "acceptDelegates": True}

    def call(self, clock: Clock, **options: Any) -> Dict[str, Any]:
        return signed(
            self.agent, clock, delegation_chain=chain_links([self.grant], INTENT), **options
        )


def test_the_guard_when_the_status_list_is_slow():
    clock = Clock()
    company = Company(clock)
    fetch = Slow(clock, company.published)
    g = the_guard(clock, company.trust, status_fetch=fetch, checks={"revocation": True})
    credential = company.call(clock)
    first, during, _ = twice(clock, lambda: g.check(credential, CALL), fetch)
    assert first.allowed, first
    refused_late(during)


def test_the_guard_when_the_authority_is_slow():
    clock = Clock()
    did, agent = identity()
    source = Slow(clock, AuthorityFacts(last_seen_epoch=1))
    g = the_guard(clock, {"issuers": [did]}, authority_source=source)
    credential = signed(agent, clock)
    first, during, _ = twice(clock, lambda: g.check(credential, CALL), source)
    assert first.allowed, first
    refused_late(during)


def test_the_guard_when_the_last_pulse_is_slow():
    clock = Clock()
    did, agent = identity()
    pulse = Slow(clock, None)
    g = the_guard(clock, {"issuers": [did]}, last_pulse=pulse)
    credential = signed(agent, clock)
    first, during, _ = twice(clock, lambda: g.check(credential, CALL), pulse)
    assert first.allowed, first
    refused_late(during)


def test_the_guard_when_an_epoch_is_slow():
    clock = Clock()
    company = Company(clock, epoch=3)

    class Epochs:
        epoch = Slow(clock, 3)

    g = the_guard(clock, company.trust, epochs=Epochs())
    credential = company.call(clock)
    first, during, _ = twice(clock, lambda: g.check(credential, CALL), Epochs.epoch)
    assert first.allowed, first
    refused_late(during)


def test_the_guard_when_the_revocation_registry_is_slow():
    clock = Clock()
    did, agent = identity()

    class Registry:
        asked = Slow(clock, False)

        def is_revoked(self, who: str) -> bool:
            return self.asked(who)

    g = the_guard(clock, {"issuers": [did]}, revocation_registry=Registry())
    credential = signed(agent, clock)
    first, during, _ = twice(clock, lambda: g.check(credential, CALL), Registry.asked)
    assert first.allowed, first
    refused_late(during)


def test_the_guard_when_the_workspace_or_the_amount_is_slow():
    clock = Clock()
    did, agent = identity()

    class Bindings:
        refusal = Slow(clock, lambda *a: None)

    g = the_guard(clock, {"issuers": [did]}, spiffe=Bindings())
    credential = signed(agent, clock)
    first, during, _ = twice(clock, lambda: g.check(credential, CALL), Bindings.refusal)
    assert first.allowed, first
    refused_late(during)

    clock = Clock()
    amount = Slow(clock, 5)
    g = the_guard(clock, {"issuers": [did]})
    paid = agent.sign({**INTENT, "amount": 5}, valid_from=clock.start, valid_seconds=LIFE)
    call = Call(action="read_events", resource="calendar/work", amount=amount)
    first, during, _ = twice(clock, lambda: g.check(paid, call), amount)
    assert first.allowed, first
    refused_late(during)


def test_the_guard_when_an_adapter_or_the_store_is_slow():
    clock = Clock()
    did, agent = identity()
    then = Slow(clock, lambda *a: None)
    g = the_guard(clock, {"issuers": [did]})
    credential = signed(agent, clock)
    # The hook runs before the mark: past the time the store keeps the key, the
    # check after the mark refuses (before then the store says it was used).
    first, during, _ = twice(
        clock, lambda: g._checked(credential, CALL, then=then), then, to=FORGOTTEN
    )
    assert first.allowed, first
    refused_late(during)

    clock = Clock()

    class SharedStore:
        """Drops a key by its own clock, as a shared store does."""

        inner = MemoryNonceTracker()

        def answer(self, key: str, expires_at: float, now: Any) -> bool:
            return self.inner.check_and_mark_sync(key, expires_at, clock().timestamp())

    store = SharedStore()
    store.check_and_mark_sync = Slow(clock, store.answer)  # type: ignore[attr-defined]
    g = the_guard(clock, {"issuers": [did]}, replay_store=store)
    credential = signed(agent, clock)
    # The store still holds the key just past the end: a second use is a replay.
    first, during, _ = twice(clock, lambda: g.check(credential, CALL), store.check_and_mark_sync)
    assert first.allowed, first
    assert (during.allowed, during.reason) == (False, "credential already used"), during
    # Once the store has let go of the key, the check after it refuses.
    clock.at(0)
    credential = signed(agent, clock)
    first, during, _ = twice(
        clock, lambda: g.check(credential, CALL), store.check_and_mark_sync, to=FORGOTTEN
    )
    assert first.allowed, first
    refused_late(during)


def test_a_first_use_and_a_presentation_that_end_during_the_check_are_refused():
    clock = Clock()
    did, agent = identity("agent.example")
    fetch = Slow(clock, document(agent))
    g = the_guard(clock, {"issuers": [did]}, did_fetch=fetch)
    fetch.to = AFTER
    clock.at(BEFORE)
    refused_late(g.check(signed(agent, clock), CALL))
    clock.at(BEFORE)
    shown = Call(action="read_events", resource="calendar/work", consume=False)
    refused_late(g.check(signed(agent, clock), shown))


def test_a_look_up_that_ends_in_time_changes_nothing():
    clock = Clock()
    did, agent = identity("agent.example")
    fetch = Slow(clock, document(agent))
    g = the_guard(clock, {"issuers": [did]}, did_fetch=fetch)
    fetch.to = LIFE + SKEW  # the last moment it counts
    credential = signed(agent, clock)
    clock.at(BEFORE)
    assert g.check(credential, CALL).allowed
    clock.at(BEFORE)
    assert g.check(credential, CALL).reason == "credential already used"


def test_a_grant_or_a_proof_that_ends_during_the_check_is_refused():
    clock = Clock()
    company = Company(clock, grant_seconds=100)
    g = the_guard(clock, company.trust, authority_source=(source := Slow(clock, AuthorityFacts())))
    credential = company.call(clock, valid_seconds=100)
    clock.at(100 + SKEW - 1)
    source.to = 100 + SKEW + 1
    refused_late(g.check(credential, CALL))

    # A proof may end before the credential it signs.
    clock = Clock()
    did, agent = identity()
    source = Slow(clock, AuthorityFacts())
    g = the_guard(clock, {"issuers": [did]}, authority_source=source)
    body = expiring_proof(agent, clock, 60)
    for consume in (True, False):
        clock.at(60 + SKEW - 1)
        source.to = 60 + SKEW + 1
        call = Call(action="read_events", resource="calendar/work", consume=consume)
        refused_late(g.check(body, call))


def test_a_session_that_ends_during_the_check_is_refused():
    clock = Clock()
    company = Company(clock, epoch=3)
    validator_did, validator = identity()
    epoch = Slow(clock, 3)

    class Epochs:
        pass

    Epochs.epoch = epoch  # type: ignore[attr-defined]
    g = the_guard(
        clock,
        company.trust,
        epochs=Epochs(),
        heartbeat={"trustedValidators": [validator_did]},
        freshness={"tiers": {"sensitive": {"requireSession": True}}},
    )
    voucher = sign_session_voucher(
        build_session_voucher(
            subject_did=company.agent_did,
            validator_dids=[validator_did],
            decay_lambda=0.0,
            initial_trust=1.0,
            max_ttl_seconds=3600,
            scope=["*"],
            valid_seconds=60,
            issued_at=clock.start,
        ),
        validator,
    )
    call = Call(
        action="read_events", resource="calendar/work", tier="sensitive", session_voucher=voucher
    )
    clock.at(10)
    assert g.check(company.call(clock), call).allowed
    clock.at(60 + SKEW - 1)
    epoch.to = 60 + SKEW + 1
    decision = g.check(company.call(clock), call)
    assert (decision.allowed, decision.reason) == (False, "no live session"), decision


class SharedStore(NonceTrackerInterface):
    """Drops a key by its own clock, as a shared store does, and is slow."""

    def __init__(self, clock: Clock) -> None:
        self.clock, self.inner = clock, MemoryNonceTracker()
        self.check_and_mark_sync = Slow(clock, self.answer)  # type: ignore[assignment]

    def answer(self, key: str, expires_at: float, now: Any = None) -> bool:
        return self.inner.check_and_mark_sync(key, expires_at, self.clock().timestamp())

    async def is_used(self, jti: str) -> bool:
        return False

    async def mark_used(self, jti: str, expires_at: int) -> None:
        return None

    async def cleanup_expired(self) -> int:
        return 0


@pytest.mark.parametrize("slow", ["the store", "the hook"])
def test_a_session_that_ends_while_the_store_or_the_hook_answers_is_refused(slow):
    clock = Clock()
    did, agent = identity()
    validator_did, validator = identity()
    store = SharedStore(clock)
    then = Slow(clock, lambda *a: None)
    g = the_guard(
        clock,
        {"issuers": [did]},
        replay_store=store,
        heartbeat={"trustedValidators": [validator_did]},
        freshness={"tiers": {"sensitive": {"requireSession": True}}},
    )
    voucher = sign_session_voucher(
        build_session_voucher(
            subject_did=did,
            validator_dids=[validator_did],
            decay_lambda=0.0,
            initial_trust=1.0,
            max_ttl_seconds=3600,
            scope=["*"],
            valid_seconds=60,
            issued_at=clock.start,
        ),
        validator,
    )
    call = Call(
        action="read_events", resource="calendar/work", tier="sensitive", session_voucher=voucher
    )
    moving = store.check_and_mark_sync if slow == "the store" else then
    clock.at(10)
    assert g._checked(signed(agent, clock), call, then=then).allowed
    clock.at(60 + SKEW - 1)
    moving.to, asked = 60 + SKEW + 1, moving.asked
    decision = g._checked(signed(agent, clock), call, then=then)
    assert moving.asked > asked
    assert (decision.allowed, decision.reason) == (False, "no live session"), decision
    # The control: the same call in time.
    moving.to = None
    clock.at(60 + SKEW - 1)
    assert g._checked(signed(agent, clock), call, then=then).allowed


@pytest.mark.parametrize("slow", ["a look-up", "the store"])
def test_an_intent_seal_that_gets_too_old_during_the_check_is_refused(slow):
    from test_guard_engine import _sealed_call
    from vouch.profiles.reasoning import LocalEscrow

    clock = Clock()
    did, agent = identity()
    _, escrow_signer = identity()
    pulses = Slow(clock, None)

    class Registry:
        asked = Slow(clock, False)

        def is_revoked(self, who: str) -> bool:
            return self.asked(who)

    store = SharedStore(clock)
    g = the_guard(
        clock,
        {"issuers": [did]},
        replay_store=store,
        revocation_registry=Registry(),
        escrow_key=escrow_signer.get_public_key_multikey(),
        last_pulse=pulses,
        freshness={"tiers": {"critical": {"intentSealMaxAge": "60s"}}},
    )
    moving = Registry.asked if slow == "a look-up" else store.check_and_mark_sync
    escrow = LocalEscrow(escrow_signer)
    deposited = clock.start - timedelta(seconds=10)
    call = Call(action="read_events", resource="calendar/work", tier="critical")
    clock.at(1)
    assert g.check(_sealed_call(agent, clock.start, deposited, escrow), call).allowed
    # 60 s of age and 30 s of skew: at 81 s the seal is too old.
    clock.at(1)
    moving.to, asked = 121, pulses.asked
    decision = g.check(_sealed_call(agent, clock.start, deposited, escrow), call)
    assert (decision.allowed, decision.reason) == (False, "intent not fresh"), decision
    assert pulses.asked == asked + 1, "the last pulse is asked for once"
    moving.to = None
    clock.at(121)
    assert not g.check(_sealed_call(agent, clock.start, deposited, escrow), call).allowed


@pytest.mark.parametrize("slow", ["the key look-up", "the amount", "the store"])
def test_a_workspace_binding_that_ends_during_the_check_is_refused(slow):
    from vouch.identity import spiffe

    clock = Clock()
    # A did:web binding is checked with the key look-up at the call.
    did, agent = identity("agent.example") if slow == "the key look-up" else identity()
    peer = "spiffe://example.org/agent/a"
    # The binding counts up to 100 s and 30 s of skew; the credential for 300 s.
    binding = spiffe.issue_binding(agent, peer, valid_seconds=100, now=clock.start)
    ready = [False]

    def key_of(who: str) -> Any:
        if not ready[0]:
            raise LookupError(who)
        return agent.get_public_key_multikey()

    resolve = Slow(clock, key_of)
    amount = Slow(clock, 5)
    store = SharedStore(clock)
    call = Call(
        action="read_events",
        resource="calendar/work",
        peer_spiffe_id=peer,
        amount=amount if slow == "the amount" else None,
    )
    moving = {"the key look-up": resolve, "the amount": amount, "the store": store}[slow]
    moving = getattr(moving, "check_and_mark_sync", moving)

    def check() -> Any:
        # New bindings each time, whose key is not found until the call, so
        # the key look-up is asked at each call.
        ready[0] = False
        bindings = spiffe.SpiffeBindings(
            [binding], key_resolver=resolve if slow == "the key look-up" else None
        )
        ready[0] = True
        g = the_guard(
            clock,
            {"issuers": [did]},
            replay_store=store,
            spiffe=bindings,
            did_fetch=lambda *a: document(agent),
        )
        clock.at(129)
        paid = agent.sign({**INTENT, "amount": 5}, valid_from=clock.start, valid_seconds=LIFE)
        return g.check(paid, call)

    assert check().allowed
    moving.to, asked = 135, moving.asked
    decision = check()
    assert moving.asked > asked
    assert (decision.allowed, decision.reason, decision.detail) == (
        False,
        "untrusted issuer",
        spiffe.DETAIL_BINDING_INVALID,
    ), decision
    moving.to = None
    assert check().allowed


def test_a_refusal_keeps_its_own_note_when_the_credential_ends_after_it():
    """The log says the credential ended during the check only when that is
    why it was refused."""
    from vouch import verifier

    clock = Clock()
    did, agent = identity("agent.example")
    g = the_guard(clock, {"issuers": [did]}, did_fetch=lambda *a: document(agent))
    bad = signed(agent, clock)
    bad["proof"] = {**bad["proof"], "proofValue": bad["proof"]["proofValue"][:-3] + "abc"}
    real = verifier._verify

    def then_late(*args: Any, **kwargs: Any) -> Any:
        outcome = real(*args, **kwargs)
        clock.at(AFTER)
        return outcome

    clock.at(BEFORE)
    verifier._verify = then_late  # type: ignore[assignment]
    try:
        decision = g.check(bad, CALL)
    finally:
        verifier._verify = real  # type: ignore[assignment]
    assert (decision.allowed, decision.reason) == (False, "credential did not verify")
    assert decision.note != LATE, decision
    # Ended during the check, and refused for it: the note says so.
    fetch = Slow(clock, document(agent))
    g = the_guard(clock, {"issuers": [did]}, did_fetch=fetch)
    clock.at(BEFORE)
    fetch.to = AFTER
    refused_late(g.check(signed(agent, clock), CALL))


# ---------------------------------------------------------------------------
# vouch.verify, Verifier and the chains
# ---------------------------------------------------------------------------


@pytest.fixture
def clock(monkeypatch):
    """The computer's clock, for the calls that take no clock of their own."""
    fake, real = Clock(), timefmt.resolve_now
    monkeypatch.setattr(
        timefmt,
        "resolve_now",
        lambda now=None, name="now": real(fake() if now is None else now, name),
    )
    return fake


class Forgetful(NonceTrackerInterface):
    """A store on its own clock that drops a key the moment it has ended."""

    def __init__(self, clock: Clock) -> None:
        self.clock = clock
        self.held: Dict[str, float] = {}

    def check_and_mark_sync(self, key: str, expires_at: float, now: Any = None) -> bool:
        moment = self.clock().timestamp()
        self.held = {k: until for k, until in self.held.items() if until >= moment}
        if key in self.held:
            return False
        self.held[key] = expires_at
        return True

    async def is_used(self, jti: str) -> bool:
        return jti in self.held

    async def mark_used(self, jti: str, expires_at: int) -> None:
        self.held[jti] = expires_at

    async def cleanup_expired(self) -> int:
        return 0


def outcomes(clock: Clock, check: Callable[[], Any], slow: Slow) -> Any:
    first, during, after = twice(clock, check, slow)
    assert first.valid, first.reason
    assert during.valid is False
    assert after.valid is False
    return during.reason


@pytest.mark.parametrize("how", ["verify", "verifier", "object"])
def test_verify_when_the_did_document_is_slow(clock, monkeypatch, how):
    from vouch import verifier
    from vouch.did.web import DIDDocument

    did, agent = identity("agent.example")
    fetch = Slow(clock, DIDDocument.from_json(document(agent)))
    monkeypatch.setattr(verifier, "_fetch_document", fetch)
    store = Forgetful(clock)
    credential = signed(agent, clock)
    own = Verifier(allow_did_resolution=True, replay_store=store)
    check = {
        "verify": lambda: vouch.verify(json.dumps(credential), replay_store=store),
        "verifier": lambda: Verifier.verify(credential, replay_store=store),
        "object": lambda: own.check_vouch_credential(credential),
    }[how]
    assert outcomes(clock, check, fetch) == "the credential expired"


def test_verify_when_the_webvh_log_is_slow(clock, monkeypatch):
    from test_did_webvh_verifier import _signer, gen

    log = gen.basic("example.com:dids:issuer")
    fetch = Slow(clock, log.bytes())
    credential = signed(_signer(log.did), clock)
    store = Forgetful(clock)
    reason = outcomes(
        clock, lambda: vouch.verify(credential, replay_store=store, did_log_fetcher=fetch), fetch
    )
    assert reason == "the credential expired"


def test_verify_when_a_resolver_or_the_status_list_is_slow(clock):
    company = Company(clock)
    credential = company.call(clock)
    fetch = Slow(clock, company.published)
    store = Forgetful(clock)
    options = {"trusted_roots": [company.did], "replay_store": store}
    reason = outcomes(clock, lambda: vouch.verify(credential, status_fetch=fetch, **options), fetch)
    assert reason == "the credential expired"

    clock.at(0)
    did, agent = identity("agent.example")
    resolver = Slow(clock, agent.get_public_key_multikey())
    credential = signed(agent, clock)
    reason = outcomes(
        clock, lambda: vouch.verify(credential, key_resolver=resolver, replay_store=store), resolver
    )
    assert reason == "the credential expired"


def test_verify_with_no_replay_store_refuses_a_credential_that_ended(clock):
    did, agent = identity("agent.example")
    resolver = Slow(clock, agent.get_public_key_multikey())
    credential = signed(agent, clock)
    clock.at(BEFORE)
    resolver.to = AFTER
    outcome = vouch.verify(credential, key_resolver=resolver, replay_store=False)
    assert (outcome.valid, outcome.reason) == (False, "the credential expired")


def test_verify_when_the_store_is_slow(clock):
    did, agent = identity()
    store = Forgetful(clock)
    slow = Slow(clock, store.check_and_mark_sync)
    store.check_and_mark_sync = slow  # type: ignore[method-assign]
    credential = signed(agent, clock)
    check = lambda: vouch.verify(credential, agent.get_public_key_multikey(), replay_store=store)  # noqa: E731
    # The store still holds the key just past the end: a second use is a replay.
    first, during, _ = twice(clock, check, slow)
    assert first.valid, first.reason
    assert (during.valid, during.reason) == (False, REASON_REPLAYED)
    # Once the store has let go of the key, the check after it refuses.
    clock.at(0)
    credential = signed(agent, clock)
    first, during, _ = twice(clock, check, slow, to=FORGOTTEN)
    assert first.valid, first.reason
    assert (during.valid, during.reason) == (False, "the credential expired")


def test_verify_marks_at_the_time_the_mark_is_made(clock):
    """Another call that let go of ended keys meanwhile makes no difference."""
    did, agent = identity("agent.example")
    store = MemoryNonceTracker()
    credential = signed(agent, clock)

    def resolve(who: str) -> Any:
        if clock() > clock.start:
            clock.at(AFTER)
            store._cleanup_now(clock().timestamp())  # as a call beside this one does
        return agent.get_public_key_multikey()

    check = lambda: vouch.verify(credential, key_resolver=resolve, replay_store=store)  # noqa: E731
    assert check().valid
    clock.at(BEFORE)
    assert check().valid is False


def test_a_time_the_caller_fixed_stays_fixed(monkeypatch):
    """``now=`` is the time every date is judged at, however long the check
    takes. Only the answer of a replay store, which forgets in real time,
    counts the seconds the check took."""
    from vouch import verifier

    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    passed = [0.0]
    monkeypatch.setattr(verifier.time, "monotonic", lambda: passed[0])
    did, agent = identity("agent.example")
    credential = agent.sign(dict(INTENT), valid_from=start, valid_seconds=LIFE)
    takes = [5.0]

    def resolve(who: str) -> Any:
        passed[0] += takes[0]
        return agent.get_public_key_multikey()

    def check(seconds: float, store: Any) -> Any:
        return vouch.verify(
            credential,
            key_resolver=resolve,
            replay_store=store,
            now=start + timedelta(seconds=seconds),
        )

    # No store: the same answer at the very last moment, fast or slow.
    for takes[0] in (0.0, 5.0, 40.0):
        assert check(LIFE + SKEW, False).valid
    # With a store: its answer counts only up to the end.
    takes[0] = 5.0
    assert check(LIFE, MemoryNonceTracker()).valid
    outcome = check(BEFORE, MemoryNonceTracker())
    assert (outcome.valid, outcome.reason) == (False, "the credential expired")
    # Part of a second counts too.
    takes[0] = 0.25
    assert check(LIFE + SKEW - 5, MemoryNonceTracker()).valid
    outcome = check(LIFE + SKEW - 0.1, MemoryNonceTracker())
    assert (outcome.valid, outcome.reason) == (False, "the credential expired")


def test_a_fixed_time_on_the_exact_end_with_a_store_is_refused():
    """A known limit, kept on purpose: with a store, the seconds the check
    took count after the store answers, so a fixed time right on the end is
    already past it. Without a store the same time is still in the window."""
    k = generate_identity()
    signer = Signer(private_key=k.private_key_jwk, did=k.did)
    credential = signer.sign(dict(INTENT), valid_seconds=LIFE)
    end = timefmt.parse_protocol_time(credential["validUntil"]) + timedelta(seconds=SKEW)
    key = signer.get_public_key_multikey()
    assert vouch.verify(credential, public_key=key, now=end, replay_store=False).valid
    outcome = vouch.verify(credential, public_key=key, now=end, replay_store=MemoryNonceTracker())
    assert (outcome.valid, outcome.reason) == (False, "the credential expired")
    early = end - timedelta(seconds=1)
    assert vouch.verify(credential, public_key=key, now=early, replay_store=MemoryNonceTracker())


def test_a_shared_store_with_a_fixed_time_is_asked_at_that_time(monkeypatch):
    """A slow check of one credential does not make the store forget another
    one that was asked at the same fixed time."""
    from vouch import verifier

    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    passed = [0.0]
    monkeypatch.setattr(verifier.time, "monotonic", lambda: passed[0])
    did, agent = identity("agent.example")
    early = start - timedelta(seconds=10)
    short = agent.sign(dict(INTENT), valid_from=early, valid_seconds=12)
    long = agent.sign(dict(INTENT), valid_from=early, valid_seconds=LIFE)
    store = MemoryNonceTracker()
    store._cleanup_interval = 0  # the store lets go of ended keys at every mark
    takes = [0.0]

    def resolve(who: str) -> Any:
        passed[0] += takes[0]
        return agent.get_public_key_multikey()

    def check(credential: Dict[str, Any]) -> Any:
        return vouch.verify(credential, key_resolver=resolve, replay_store=store, now=start)

    assert check(short).valid
    assert check(short).reason == REASON_REPLAYED
    takes[0] = 40.0
    assert check(long).valid
    takes[0] = 0.0
    outcome = check(short)
    assert (outcome.valid, outcome.reason) == (False, REASON_REPLAYED)


def test_the_guard_judges_every_date_on_its_own_clock(monkeypatch):
    """A guard whose clock stands still gets no real seconds added."""
    from vouch import verifier

    passed = [0.0]
    monkeypatch.setattr(verifier.time, "monotonic", lambda: passed[0])
    clock = Clock()
    did, agent = identity("agent.example")

    def resolve(who: str) -> Any:
        passed[0] += 40.0
        return document(agent)

    g = the_guard(clock, {"issuers": [did]}, did_fetch=resolve)
    clock.at(BEFORE)
    assert g.check(signed(agent, clock), CALL).allowed


def test_a_device_chain_whose_last_step_ends_during_the_check(clock):
    root_did, root = identity()
    device_did, device = identity()
    grant = enroll_device(root, device_did=device_did, **INTENT)
    action = signed(device, clock, parent_credential=grant)
    asked = Slow(clock, False)
    options = {
        "trusted_roots": {root_did: root.get_public_key_multikey()},
        # The last question asked, once every signature was checked.
        "revoked": lambda who: who == action["id"] and asked(who),
        "check_status": False,
    }

    def check(**more: Any) -> Any:
        return verify_delegated_chain([grant, action], **options, **more)

    store = Forgetful(clock)
    first, during, _ = twice(clock, lambda: check(replay_store=store), asked)
    assert first.ok, first.reason
    assert (during.ok, during.reason) == (False, "the credential expired")
    # With nothing remembered, the end still counts.
    clock.at(BEFORE)
    asked.to = AFTER
    assert check(replay_store=False).ok is False


def _proof_ends_at(
    signer: Signer, intent: Dict[str, Any], start: datetime, valid_seconds: int, ends: int
) -> Dict[str, Any]:
    """A credential whose proof expires ``ends`` seconds after ``start``."""
    body = {
        k: v
        for k, v in signer.sign(intent, valid_from=start, valid_seconds=valid_seconds).items()
        if k != "proof"
    }
    proof = {
        "type": "DataIntegrityProof",
        "cryptosuite": "eddsa-jcs-2022",
        "created": timefmt.format_protocol_time(start),
        "expires": timefmt.format_protocol_time(start + timedelta(seconds=ends)),
        "verificationMethod": signer.verification_method_id(),
        "proofPurpose": "assertionMethod",
    }
    signature = signer._raw_priv.sign(data_integrity.hash_data(body, proof))
    return {**body, "proof": {**proof, "proofValue": "z" + multikey._b58encode(signature)}}


@pytest.mark.parametrize("store", [False, "memory"])
def test_a_separate_grant_whose_proof_ends_during_the_check_is_refused(clock, store):
    """A grant sent beside the action, not inside it, counts only while its
    proof does, up to the mark and after the store answers."""
    root_did, root = identity()
    device_did, device = identity()
    # The grant counts for an hour, its proof up to 60 s and 30 s of skew.
    grant = _proof_ends_at(
        root, {**INTENT, "delegatee": device_did}, clock.start, valid_seconds=3600, ends=60
    )
    asked = Slow(clock, False)
    held = Forgetful(clock)
    held.check_and_mark_sync = Slow(clock, held.check_and_mark_sync)  # type: ignore[assignment]

    def check() -> Any:
        action = device.sign(dict(INTENT), valid_from=clock.now, valid_seconds=40)
        return verify_delegated_chain(
            [grant, action],
            trusted_roots={root_did: root.get_public_key_multikey()},
            revoked=lambda who: who == device_did and asked(who),
            check_status=False,
            replay_store=held if store else False,
        )

    clock.at(88)
    assert check().ok
    for moving in [asked] + ([held.check_and_mark_sync] if store else []):
        clock.at(88)
        moving.to = 95
        result = check()
        moving.to = None
        assert (result.ok, result.reason) == (False, "the credential expired"), moving
    clock.at(95)
    assert check().ok is False


def test_a_grant_list_whose_first_grant_ends_during_the_check_is_refused(clock):
    root_did, root = identity()
    middle_did, middle = identity()
    last_did = identity()[0]
    first = _proof_ends_at(
        root, {**INTENT, "delegatee": middle_did}, clock.start, valid_seconds=3600, ends=60
    )
    asked = Slow(clock, False)

    def check() -> Any:
        # The second grant is sent beside the first, not inside it.
        second = middle.sign(
            {**INTENT, "delegatee": last_did}, valid_from=clock.now, valid_seconds=40
        )
        return verify_delegated_chain(
            [first, second],
            trusted_roots={root_did: root.get_public_key_multikey()},
            revoked=lambda who: who == middle_did and asked(who),
            check_status=False,
            grants_only=True,
        )

    clock.at(88)
    assert check().ok
    asked.to = 95
    outcome = check()
    assert (outcome.ok, outcome.reason) == (False, "the credential expired")


def test_a_grant_chain_that_ends_during_the_check(clock):
    root_did, root = identity()
    grant = root.sign(
        {**INTENT, "delegatee": identity()[0]}, valid_from=clock.start, valid_seconds=LIFE
    )
    asked = Slow(clock, False)
    options = {
        "trusted_roots": {root_did: root.get_public_key_multikey()},
        "revoked": asked,
        "check_status": False,
        "grants_only": True,
    }
    assert verify_delegated_chain([grant], **options).ok
    clock.at(BEFORE)
    asked.to = AFTER
    assert verify_delegated_chain([grant], **options).ok is False


def test_remember_once_refuses_a_credential_that_has_ended(clock):
    did, agent = identity()
    credential = signed(agent, clock)
    store = Forgetful(clock)
    assert remember_once(credential, store) is None
    assert remember_once(credential, store) == REASON_REPLAYED
    clock.at(LIFE + SKEW)
    assert remember_once(credential, store) == REASON_REPLAYED
    clock.at(AFTER)
    assert remember_once(credential, store) == "the credential expired"
    assert remember_once(credential, False) == "the credential expired"
    # A longer clock skew, given by the caller, still counts: the credential
    # has not ended for it, and the store still holds it as used.
    assert remember_once(credential, store, clock_skew_seconds=60) == REASON_REPLAYED


def test_remember_once_counts_a_proof_that_ends_first(clock):
    """The proof's own end counts, the same in every language."""
    did, agent = identity()
    credential = expiring_proof(agent, clock, 60)
    clock.at(60 + SKEW)
    assert remember_once(credential, Forgetful(clock)) is None
    clock.at(60 + SKEW + 1)
    assert remember_once(credential, Forgetful(clock)) == "the credential expired"
    assert remember_once(credential, False) == "the credential expired"


# ---------------------------------------------------------------------------
# The other places that look something up before they act
# ---------------------------------------------------------------------------


def seconds_to_the_end(clock: Clock, valid_until: str) -> float:
    """The last moment ``valid_until`` counts, in seconds on ``clock``."""
    return (timefmt.parse_protocol_time(valid_until) - clock.start).total_seconds() + SKEW


def test_a_governed_call_that_ends_before_the_count_uses_no_call():
    from vouch import delegate
    from vouch.profiles import governor as gv
    from vouch.profiles.governor.uses import ReplayStoreUseCounter
    from vouch.profiles.reasoning import evidence_anchor

    clock = Clock()
    (_, owner), (_, governor), (_, worker) = identity(), identity(), identity()
    standing = delegate(
        action=["search"],
        target=TARGET,
        resource=gv.CALL_RESOURCE,
        to=governor.did,
        signer=owner,
        valid_seconds=86400,
    )
    tools = {"search": {"arguments": {"q": {"source": "data", "type": "string"}}, "calls": 8}}
    chain = gv.issue_task_grant(
        governor, standing, worker_did=worker.did, tools=tools, target=TARGET, worker_epoch=0
    )["search"]
    store = MemoryNonceTracker()

    class Counter:
        inner, asked = ReplayStoreUseCounter(store), 0

        def check_and_increment_sync(self, *args: Any) -> bool:
            Counter.asked += 1
            return self.inner.check_and_increment_sync(*args)

    class Epochs:
        epoch = Slow(clock, 0)

    guard = Guard(
        gv.tool_policy(owner_did=owner.did, target=TARGET, tools={"search": "routine"}),
        replay_store=store,
        clock=clock,
    )
    guarded = gv.TaskGrantGuard(
        guard, governor_did=governor.did, use_counter=Counter(), epochs=Epochs()
    )
    arguments = {"q": "rent"}
    asked = "Find what I pay in rent."
    credential = gv.sign_governed_call(
        worker,
        chain,
        "search",
        arguments,
        target=TARGET,
        anchors=[evidence_anchor("asked", gv.content_hash(asked), evidence=asked)],
    ).credential
    end = seconds_to_the_end(clock, credential["validUntil"])

    clock.at(end - 1)
    Epochs.epoch.to = end + 1
    refused_late(guarded.check(credential, "search", arguments))
    assert Epochs.epoch.asked and Counter.asked == 0
    # In time, the same credential is a first use, and uses one call.
    clock.at(end - 1)
    Epochs.epoch.to = end
    assert guarded.check(credential, "search", arguments).allowed
    assert Counter.asked == 1


def test_a_governed_call_whose_proof_ends_before_the_count_is_refused_as_ended():
    """A proof that ends during the check is refused with the guard's own
    answer, never as a store that could not answer."""
    from vouch import delegate
    from vouch.profiles import governor as gv
    from vouch.profiles.governor.uses import ReplayStoreUseCounter
    from vouch.profiles.reasoning import evidence_anchor

    clock = Clock()
    (_, owner), (_, governor), (_, worker) = identity(), identity(), identity()
    standing = delegate(
        action=["search"],
        target=TARGET,
        resource=gv.CALL_RESOURCE,
        to=governor.did,
        signer=owner,
        valid_seconds=86400,
    )
    tools = {"search": {"arguments": {"q": {"source": "data", "type": "string"}}, "calls": 8}}
    chain = gv.issue_task_grant(
        governor, standing, worker_did=worker.did, tools=tools, target=TARGET, worker_epoch=0
    )["search"]
    store = MemoryNonceTracker()
    counter = Slow(clock, ReplayStoreUseCounter(store).check_and_increment_sync)

    class Counter:
        check_and_increment_sync = staticmethod(counter)

    class Epochs:
        epoch = Slow(clock, 0)

    guard = Guard(
        gv.tool_policy(owner_did=owner.did, target=TARGET, tools={"search": "routine"}),
        replay_store=store,
        clock=clock,
    )
    guarded = gv.TaskGrantGuard(
        guard, governor_did=governor.did, use_counter=Counter(), epochs=Epochs()
    )
    arguments = {"q": "rent"}
    signed_call = gv.sign_governed_call(
        worker,
        chain,
        "search",
        arguments,
        target=TARGET,
        anchors=[evidence_anchor("asked", gv.content_hash("x"), evidence="x")],
    ).credential
    # The same call, with a proof that ends 60 seconds after the clock starts.
    body = {k: v for k, v in signed_call.items() if k != "proof"}
    proof = {k: v for k, v in signed_call["proof"].items() if k != "proofValue"}
    proof["expires"] = timefmt.format_protocol_time(clock.start + timedelta(seconds=60))
    signature = worker._raw_priv.sign(data_integrity.hash_data(body, proof))
    credential = {**body, "proof": {**proof, "proofValue": "z" + multikey._b58encode(signature)}}

    clock.at(60 + SKEW - 1)
    Epochs.epoch.to = 60 + SKEW + 1
    refused_late(guarded.check(credential, "search", arguments))
    assert Epochs.epoch.asked and counter.asked == 0


def test_a_governed_call_that_ends_while_it_is_counted_is_refused():
    """A slow call counter: the call is refused. The count it made stays
    spent, since a count cannot be given back."""
    from vouch import delegate
    from vouch.profiles import governor as gv
    from vouch.profiles.governor.uses import ReplayStoreUseCounter
    from vouch.profiles.reasoning import evidence_anchor

    clock = Clock()
    (_, owner), (_, governor), (_, worker) = identity(), identity(), identity()
    standing = delegate(
        action=["search"],
        target=TARGET,
        resource=gv.CALL_RESOURCE,
        to=governor.did,
        signer=owner,
        valid_seconds=86400,
    )
    tools = {"search": {"arguments": {"q": {"source": "data", "type": "string"}}, "calls": 8}}
    chain = gv.issue_task_grant(
        governor, standing, worker_did=worker.did, tools=tools, target=TARGET, worker_epoch=0
    )["search"]
    store = MemoryNonceTracker()
    counter = Slow(clock, ReplayStoreUseCounter(store).check_and_increment_sync)

    class Counter:
        check_and_increment_sync = staticmethod(counter)

    guard = Guard(
        gv.tool_policy(owner_did=owner.did, target=TARGET, tools={"search": "routine"}),
        replay_store=store,
        clock=clock,
    )
    guarded = gv.TaskGrantGuard(guard, governor_did=governor.did, use_counter=Counter())
    arguments = {"q": "rent"}
    credential = gv.sign_governed_call(
        worker,
        chain,
        "search",
        arguments,
        target=TARGET,
        anchors=[evidence_anchor("asked", gv.content_hash("x"), evidence="x")],
    ).credential
    end = seconds_to_the_end(clock, credential["validUntil"])
    clock.at(end - 1)
    counter.to = end + 1
    refused_late(guarded.check(credential, "search", arguments))
    assert counter.asked == 1
    # The same credential again is refused, whatever the clock says.
    counter.to = None
    clock.at(end - 1)
    assert guarded.check(credential, "search", arguments).allowed is False


@pytest.mark.parametrize("kind", ["memory", "copies", "keeps"])
def test_a_session_voucher_that_ends_while_it_is_asked_for_is_not_served(kind: str):
    pytest.importorskip("fastapi", reason="fastapi not installed")
    from fastapi.testclient import TestClient

    from _heartbeat_keys import resolve, signed_session
    from vouch.heartbeat.validator import HeartbeatValidator
    from vouch.servers.validator.server import VoucherStore, create_validator_app

    clock = Clock()
    did, validator = identity("validator.example.com")
    revoked = Slow(clock, False)

    class Registry:
        async def is_revoked(self, who: str) -> bool:
            return revoked(who)

    class Copies(VoucherStore):
        """Hands back a fresh copy on every read, as a store that keeps
        vouchers as text does."""

        def get(self, *args: Any, **kwargs: Any) -> Any:
            found = super().get(*args, **kwargs)
            return None if found is None else json.loads(json.dumps(found))

    class Keeps(Copies):
        """Also never drops an ended voucher on its own."""

        def get(self, did: str, session_id: str, now: Any = None) -> Any:
            return super().get(did, session_id)

    coordinator = HeartbeatValidator(key_resolver=resolve, validator_did=did, clock=clock)
    vouchers = {"memory": VoucherStore, "copies": Copies, "keeps": Keeps}[kind]()
    app = create_validator_app(
        coordinator=coordinator, signer=validator, revocation=Registry(), voucher_store=vouchers
    )
    client = TestClient(app)
    agent = "did:web:agent.example.com"
    request = signed_session(agent).build_request().to_dict()
    answer = client.post("/heartbeat", json=request)
    assert answer.status_code == 200, answer.text
    path = f"/vouchers/{agent}/{request['session_id']}"
    end = seconds_to_the_end(clock, answer.json()["session_voucher"]["validUntil"]) - SKEW

    clock.at(end - 2)
    revoked.to = end - 1
    assert client.get(path).status_code == 200
    clock.at(end - 2)
    revoked.to = end + 1
    gone = client.get(path)
    assert (gone.status_code, gone.json()) == (404, {"error": "no_voucher_for_session"})
    if kind != "keeps":
        # The ended voucher is dropped from the store at once.
        assert len(vouchers) == 0


def test_a_robot_request_that_ends_while_its_grant_status_is_read_is_refused():
    from test_ros2_action_gate import grant_for, granted_gate, request_under
    from vouch_ros2 import grants as grant_rules

    clock = Clock()
    core, info, operator, delegate, _ = granted_gate()
    verifier = core.request_verifier

    def unreachable(url: str) -> Any:
        raise grant_rules.StatusListUnreachable(url)

    lists = Slow(clock, unreachable)
    verifier.status_source = type("Lists", (), {"get": staticmethod(lists)})()
    verifier._now = clock
    entry = build_status_list_entry(status_list_credential=STATUS_URL, status_list_index=0)
    grant = grant_for(operator, delegate, info["did"], credential_status=entry)

    request = request_under(delegate, info["did"], grant)
    end = seconds_to_the_end(clock, request["validUntil"])
    clock.at(end - 1)
    lists.to = end + 1
    action, reasons, _ = verifier.check(request)
    assert lists.asked == 1
    assert (action, reasons) == (None, ["request refused: the credential expired"])
    # One whose list answers in time is still let through.
    request = request_under(delegate, info["did"], grant)
    end = seconds_to_the_end(clock, request["validUntil"])
    clock.at(end - 1)
    lists.to = end
    action, reasons, _ = verifier.check(request)
    assert action is not None and reasons == []

    # A grant whose proof ends first, while its list is read: the same rule
    # as the verifier, so it is refused too.
    grant = grant_for(operator, delegate, info["did"], credential_status=entry)
    body = {k: v for k, v in grant.items() if k != "proof"}
    proof = {k: v for k, v in grant["proof"].items() if k != "proofValue"}
    # A request lives 30 seconds: the grant's proof ends 10 seconds in.
    proof["expires"] = timefmt.format_protocol_time(clock.start + timedelta(seconds=10))
    signature = operator._raw_priv.sign(data_integrity.hash_data(body, proof))
    grant = {**body, "proof": {**proof, "proofValue": "z" + multikey._b58encode(signature)}}
    for to, refused in ((10 + SKEW + 1, True), (10 + SKEW, False)):
        clock.at(10 + SKEW - 1)
        lists.to = to
        action, reasons, _ = verifier.check(request_under(delegate, info["did"], grant))
        if refused:
            assert (action, reasons) == (None, ["request refused: the credential expired"])
        else:
            assert action is not None and reasons == [], reasons


def test_the_robot_gate_uses_the_same_end_rule_as_the_verifier():
    """The ROS 2 package keeps its own copy of the end rule, so it runs with
    every vouch-protocol it supports. The copy gives the same answers."""
    import test_ros2_action_gate  # noqa: F401 - puts vouch_ros2 on the path
    from vouch_ros2.core import _has_ended as robot_rule
    from vouch.verifier import _has_ended as verifier_rule

    clock = Clock()
    root_did, root = identity()
    device_did, device = identity()
    grant = _proof_ends_at(
        root, {**INTENT, "delegatee": device_did}, clock.start, valid_seconds=3600, ends=60
    )
    chained = signed(device, clock, parent_credential=grant)
    broken_chain = json.loads(json.dumps(chained))
    broken_chain["credentialSubject"]["delegationChain"][0]["parentCredential"]["validUntil"] = 7
    cases = [
        signed(device, clock),
        expiring_proof(device, clock, 20),
        chained,
        broken_chain,
        {**signed(device, clock), "validUntil": "not a time"},
        {**signed(device, clock), "proof": [{"expires": "2020-01-01T00:00:00Z"}]},
        {"credentialSubject": {"delegationChain": {"not": "a list"}}, "validUntil": "x"},
    ]
    for seconds in (0, 20 + SKEW, 20 + SKEW + 1, 60 + SKEW + 1, LIFE + SKEW, AFTER):
        clock.at(seconds)
        for case in cases:
            for skew in (0, SKEW):
                assert robot_rule(case, clock(), skew) == verifier_rule(case, clock(), skew)


# ---------------------------------------------------------------------------
# A status list or an authority state that stops counting during the check
# ---------------------------------------------------------------------------

LIST_ENDED = "a status list stopped counting while the call was being checked"


def _list_guard(clock: Clock, slow: str, **options: Any) -> "tuple[Guard, Slow]":
    """A guard over Company's grant list, with one slow step after the
    verification: the authority source or the replay store."""
    company = options.pop("company")
    if slow == "the store":
        store = SharedStore(clock)
        options["replay_store"] = store
        moving = store.check_and_mark_sync
    else:
        moving = Slow(clock, AuthorityFacts(last_seen_epoch=1))
        options["authority_source"] = moving
    g = the_guard(
        clock,
        company.trust,
        status_fetch=lambda *a: company.published,
        checks={"revocation": True},
        **options,
    )
    return g, moving


@pytest.mark.parametrize("slow", ["the authority source", "the store"])
def test_a_grant_status_list_that_ends_during_the_check_is_refused(slow):
    clock = Clock()
    company = Company(clock)
    # The list counts until 100 seconds plus the skew.
    company.published = company.signer.sign_status_list(
        StatusList(status_list_id=STATUS_URL), valid_seconds=100, valid_from=clock.start
    )
    g, moving = _list_guard(clock, slow, company=company)
    clock.at(100 + SKEW - 1)
    assert g.check(company.call(clock), CALL).allowed
    moving.to = 100 + SKEW + 5
    clock.at(100 + SKEW - 1)
    during = g.check(company.call(clock), CALL)
    assert (during.allowed, during.reason, during.note) == (
        False,
        "grant status unavailable",
        LIST_ENDED,
    ), during
    # The same call checked at that time is refused for the same reason.
    moving.to = None
    clock.at(100 + SKEW + 5)
    direct = g.check(company.call(clock), CALL)
    assert (direct.allowed, direct.reason) == (False, "grant status unavailable"), direct


@pytest.mark.parametrize("slow", ["the authority source", "the store"])
def test_a_status_list_that_gets_too_old_during_the_check_is_refused(slow):
    clock = Clock()
    company = Company(clock)
    company.published = company.signer.sign_status_list(
        StatusList(status_list_id=STATUS_URL), valid_from=clock.start
    )
    g, moving = _list_guard(
        clock, slow, company=company, freshness={"tiers": {"routine": {"statusMaxAge": "100s"}}}
    )
    clock.at(99)
    assert g.check(company.call(clock), CALL).allowed
    moving.to = 101
    clock.at(99)
    during = g.check(company.call(clock), CALL)
    assert (during.allowed, during.reason, during.note) == (
        False,
        "grant status unavailable",
        LIST_ENDED,
    ), during
    moving.to = None
    clock.at(101)
    direct = g.check(company.call(clock), CALL)
    assert (direct.allowed, direct.reason, direct.note) == (
        False,
        "grant status unavailable",
        "the status list is older than this tier accepts",
    ), direct


def test_the_credentials_own_status_list_that_ends_during_the_store_is_refused():
    clock = Clock()
    did, agent = identity()
    lists = StatusList(status_list_id=STATUS_URL)
    entry = build_status_list_entry(
        status_list_credential=STATUS_URL, status_list_index=lists.allocate_index()
    )
    published = agent.sign_status_list(lists, valid_seconds=100, valid_from=clock.start)
    store = SharedStore(clock)
    g = the_guard(
        clock,
        {"issuers": [did]},
        status_fetch=lambda *a: published,
        checks={"revocation": True},
        replay_store=store,
    )
    clock.at(100 + SKEW - 1)
    assert g.check(signed(agent, clock, credential_status=entry), CALL).allowed
    store.check_and_mark_sync.to = 100 + SKEW + 5
    clock.at(100 + SKEW - 1)
    during = g.check(signed(agent, clock, credential_status=entry), CALL)
    assert (during.allowed, during.reason, during.note) == (
        False,
        "revocation status unavailable",
        LIST_ENDED,
    ), during


def test_verify_refuses_a_status_list_that_ends_while_the_store_answers(clock):
    company = Company(clock)
    company.published = company.signer.sign_status_list(
        StatusList(status_list_id=STATUS_URL), valid_seconds=100, valid_from=clock.start
    )
    store = Forgetful(clock)
    slow = Slow(clock, store.check_and_mark_sync)
    store.check_and_mark_sync = slow  # type: ignore[method-assign]
    options = {
        "trusted_roots": [company.did],
        "replay_store": store,
        "status_fetch": lambda *a: company.published,
    }
    clock.at(100 + SKEW - 1)
    assert vouch.verify(company.call(clock), **options).valid
    slow.to = 100 + SKEW + 5
    clock.at(100 + SKEW - 1)
    during = vouch.verify(company.call(clock), **options)
    assert (during.valid, during.reason) == (False, "delegation_status_unavailable")
    slow.to = None
    clock.at(100 + SKEW + 5)
    direct = vouch.verify(company.call(clock), **options)
    assert (direct.valid, direct.reason) == (False, "delegation_status_unavailable")


def test_the_status_list_end_rule_reads_every_time_on_the_list():
    from vouch.verifier import _status_ends, _status_refusal

    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    at = lambda s: timefmt.format_protocol_time(start + timedelta(seconds=s))  # noqa: E731
    ns = lambda s: timefmt.datetime_to_ns(start + timedelta(seconds=s))  # noqa: E731
    lists = {
        "a": {"validUntil": at(100), "proof": {"expires": at(50)}},
        "b": {"validUntil": at(200), "proof": [{"expires": at(300)}, {}]},
        "c": {"proof": {}},
        "d": {"validUntil": "not a time"},
        "e": {"validUntil": at(200), "proof": [{"expires": 7}]},
    }
    assert _status_ends(lists, SKEW) == {
        "a": ns(50 + SKEW),
        "b": ns(200 + SKEW),
        "d": 0,
        "e": 0,
    }
    own = {"credentialStatus": [{"statusListCredential": "a"}, "junk"]}
    ends = {"a": ns(80), "b": ns(60)}
    assert _status_refusal(own, ends, start + timedelta(seconds=60)) is None
    assert _status_refusal(own, ends, start + timedelta(seconds=61)) == (
        "delegation_status_unavailable"
    )
    assert _status_refusal(own, ends, start + timedelta(seconds=81)) == "status_unavailable"
    assert _status_refusal({}, {"a": ns(0)}, start) is None


@pytest.mark.parametrize("slow", ["the store", "the registry"])
def test_an_authority_state_that_ends_during_the_check_is_refused(slow):
    from vouch.status.authority import authority_state_digest, sign_authority_state

    clock = Clock()
    did, agent = identity()
    authority_did, authority = identity()
    validator_did, validator = identity()
    state = sign_authority_state(
        authority, 3, subject_did=did, valid_from=clock.start, valid_seconds=100
    )
    # The voucher outlives the state it records, so only the state's own end
    # can refuse the call.
    voucher = sign_session_voucher(
        build_session_voucher(
            subject_did=did,
            validator_dids=[validator_did],
            decay_lambda=0.0,
            initial_trust=1.0,
            max_ttl_seconds=3600,
            scope=["*"],
            valid_seconds=600,
            issued_at=clock.start,
            authority={
                "digest": authority_state_digest(state),
                "epoch": 3,
                "status": "active",
                "issuer": authority_did,
                "valid_until": clock.start + timedelta(seconds=600),
            },
        ),
        validator,
    )
    facts = AuthorityFacts(last_seen_epoch=3, state=state, trusted_authorities=[authority_did])
    store = SharedStore(clock)

    class Registry:
        asked = Slow(clock, False)

        def is_revoked(self, who: str) -> bool:
            return self.asked(who)

    g = the_guard(
        clock,
        {"issuers": [did]},
        replay_store=store,
        authority_source=lambda *a: facts,
        revocation_registry=Registry(),
        heartbeat={"trustedValidators": [validator_did]},
    )
    moving = store.check_and_mark_sync if slow == "the store" else Registry.asked
    call = Call(action="read_events", resource="calendar/work", session_voucher=voucher)
    clock.at(100 + SKEW - 1)
    assert g.check(signed(agent, clock), call).allowed
    moving.to, asked = 100 + SKEW + 5, moving.asked
    clock.at(100 + SKEW - 1)
    during = g.check(signed(agent, clock), call)
    assert moving.asked > asked
    assert (during.allowed, during.reason) == (False, "authority not fresh"), during
    moving.to = None
    clock.at(100 + SKEW + 5)
    direct = g.check(signed(agent, clock), call)
    assert (direct.allowed, direct.reason, direct.note) == (
        False,
        "authority not fresh",
        during.note,
    ), direct


# ---------------------------------------------------------------------------
# Chains: every credential and every status list counts to the end
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("slow", ["the revocation answer", "the next key", "the store"])
def test_a_fleet_grant_list_that_ends_during_the_check_is_refused(clock, slow):
    from vouch.identity.fleet import _verify_delegated_chain

    root_did, root = identity()
    device_did, device = identity()
    lists = StatusList(status_list_id=STATUS_URL)
    grant = root.sign(
        {**INTENT, "delegatee": device_did},
        valid_from=clock.start,
        valid_seconds=3600,
        credential_status=build_status_list_entry(
            status_list_credential=STATUS_URL, status_list_index=lists.allocate_index()
        ),
    )
    published = root.sign_status_list(lists, valid_seconds=100, valid_from=clock.start)
    asked = Slow(clock, False)
    resolver = Slow(clock, None)
    held = Forgetful(clock)
    store = Slow(clock, held.check_and_mark_sync)
    held.check_and_mark_sync = store  # type: ignore[method-assign]
    moving = {"the revocation answer": asked, "the next key": resolver, "the store": store}[slow]

    def check() -> Any:
        action = device.sign(dict(INTENT), valid_from=clock.now, valid_seconds=60)
        return _verify_delegated_chain(
            [grant, action],
            {root_did: root.get_public_key_multikey()},
            {
                "check_status": True,
                "status_fetch": lambda url: published,
                "key_resolver": lambda did: resolver(did) if did == device_did else None,
            },
            revoked=lambda who: who == root_did and asked(who),
            replay_store=held,
        )

    clock.at(100 + SKEW - 1)
    assert check().ok
    # A list that still counts when the slow step answers changes nothing.
    moving.to = 100 + SKEW
    clock.at(100 + SKEW - 1)
    assert check().ok
    moving.to = 100 + SKEW + 5
    clock.at(100 + SKEW - 1)
    during = check()
    assert (during.ok, during.reason) == (False, "credential 0 failed verification")
    assert moving.asked >= 1
    # The same answer as a chain checked at that time.
    moving.to = None
    clock.at(100 + SKEW + 5)
    direct = check()
    assert (direct.ok, direct.reason) == (False, "credential 0 failed verification")


def test_a_fleet_grant_list_counts_to_its_end_for_a_grant_chain(clock):
    from vouch.identity.fleet import _verify_delegated_chain

    root_did, root = identity()
    device_did, _ = identity()
    lists = StatusList(status_list_id=STATUS_URL)
    grant = root.sign(
        {**INTENT, "delegatee": device_did},
        valid_from=clock.start,
        valid_seconds=3600,
        credential_status=build_status_list_entry(
            status_list_credential=STATUS_URL, status_list_index=lists.allocate_index()
        ),
    )
    published = root.sign_status_list(lists, valid_seconds=100, valid_from=clock.start)
    asked = Slow(clock, False)

    def check() -> Any:
        return _verify_delegated_chain(
            [grant],
            {root_did: root.get_public_key_multikey()},
            {"check_status": True, "status_fetch": lambda url: published},
            revoked=asked,
            grants_only=True,
        )

    clock.at(100 + SKEW - 1)
    assert check().ok
    asked.to = 100 + SKEW + 1
    clock.at(100 + SKEW - 1)
    assert (check().ok, check().reason) == (False, "credential 0 failed verification")


def _identity_chain(clock: Clock, **lives: int) -> Dict[str, Any]:
    from vouch.identity.root_of_trust import (
        ACTION_ISSUE_AGENT_IDENTITY,
        build_agent_identity,
        build_recognized_issuer,
        build_root_of_trust,
        generate_did_key_identity,
    )

    root, issuer, agent = (Signer.from_keypair(generate_did_key_identity()) for _ in range(3))
    year = 365 * 86400
    return {
        "root": root,
        "agent": agent,
        "root_credential": build_root_of_trust(
            root, name="Root", valid_seconds=lives.get("root", year), valid_from=clock.start
        ),
        "recognized": build_recognized_issuer(
            root,
            issuer_did=issuer.did,
            recognized_actions=[ACTION_ISSUE_AGENT_IDENTITY],
            valid_seconds=lives.get("recognized", year),
            valid_from=clock.start,
        ),
        "identity": build_agent_identity(
            issuer,
            subject_did=agent.did,
            attributes={"owner": "Acme"},
            valid_seconds=lives.get("identity", year),
            valid_from=clock.start,
        ),
    }


@pytest.mark.parametrize(
    "which, slow",
    [
        ("identity", "the store"),
        ("recognized", "the store"),
        ("root", "the store"),
        ("identity", "the revocation answer"),
        ("recognized", "the revocation answer"),
    ],
)
def test_an_identity_chain_credential_that_ends_during_the_check_is_refused(
    clock, monkeypatch, which, slow
):
    from vouch.identity import root_of_trust as RT

    monkeypatch.setattr(RT, "_now_text", lambda: timefmt.format_protocol_time(clock()))
    chain = _identity_chain(clock, **{which: 100})
    held = Forgetful(clock)
    store = Slow(clock, held.check_and_mark_sync)
    held.check_and_mark_sync = store  # type: ignore[method-assign]
    asked = Slow(clock, False)
    moving = store if slow == "the store" else asked
    reason = {"identity": "identity_", "recognized": "recognized_issuer_", "root": "root_"}[which]

    def check() -> Any:
        action = chain["agent"].sign(dict(INTENT), valid_from=clock.now, valid_seconds=60)
        return RT.verify_identity_chain(
            chain["identity"],
            chain["recognized"],
            trusted_root=chain["root"].did,
            action_credential=action,
            root_credential=chain["root_credential"],
            replay_store=held,
            is_revoked=asked,
        )

    clock.at(100 + SKEW - 1)
    assert check().ok
    moving.to = 100 + SKEW
    clock.at(100 + SKEW - 1)
    assert check().ok
    moving.to = 100 + SKEW + 5
    clock.at(100 + SKEW - 1)
    during = check()
    assert (during.ok, during.reason) == (False, reason + "expired")
    moving.to = None
    clock.at(100 + SKEW + 5)
    direct = check()
    assert (direct.ok, direct.reason) == (False, reason + "expired")


def test_an_identity_chain_without_an_action_counts_to_its_end(clock, monkeypatch):
    from vouch.identity import root_of_trust as RT

    monkeypatch.setattr(RT, "_now_text", lambda: timefmt.format_protocol_time(clock()))
    chain = _identity_chain(clock, recognized=100)
    asked = Slow(clock, False)

    def check() -> Any:
        return RT.verify_identity_chain(
            chain["identity"],
            chain["recognized"],
            trusted_root=chain["root"].did,
            is_revoked=asked,
        )

    clock.at(100 + SKEW - 1)
    assert check().ok
    asked.to = 100 + SKEW + 1
    clock.at(100 + SKEW - 1)
    assert (check().ok, check().reason) == (False, "recognized_issuer_expired")


def test_an_identity_chain_action_status_list_that_ends_during_the_store_is_refused(
    clock, monkeypatch
):
    from vouch import verifier as V
    from vouch.identity import root_of_trust as RT

    monkeypatch.setattr(RT, "_now_text", lambda: timefmt.format_protocol_time(clock()))
    chain = _identity_chain(clock)
    agent = chain["agent"]
    lists = StatusList(status_list_id=STATUS_URL)
    entry = build_status_list_entry(
        status_list_credential=STATUS_URL, status_list_index=lists.allocate_index()
    )
    published = agent.sign_status_list(lists, valid_seconds=100, valid_from=clock.start)

    def fetch(url: str, status_fetch: Any, source: Any, validate: Any = None) -> Any:
        assert url == STATUS_URL
        if validate is not None and not validate(published):
            return None
        return published

    monkeypatch.setattr(V, "_fetch_status_list", fetch)
    held = Forgetful(clock)
    store = Slow(clock, held.check_and_mark_sync)
    held.check_and_mark_sync = store  # type: ignore[method-assign]

    def check() -> Any:
        action = agent.sign(
            dict(INTENT), valid_from=clock.now, valid_seconds=60, credential_status=entry
        )
        return RT.verify_identity_chain(
            chain["identity"],
            chain["recognized"],
            trusted_root=chain["root"].did,
            action_credential=action,
            root_credential=chain["root_credential"],
            replay_store=held,
        )

    clock.at(100 + SKEW - 1)
    assert check().ok
    # A list that still counts when the store answers changes nothing.
    store.to = 100 + SKEW
    clock.at(100 + SKEW - 1)
    assert check().ok
    store.to = 100 + SKEW + 5
    clock.at(100 + SKEW - 1)
    during = check()
    assert (during.ok, during.reason) == (False, "action_proof_invalid")
    # The same answer as a chain checked at that time.
    store.to = None
    clock.at(100 + SKEW + 5)
    direct = check()
    assert (direct.ok, direct.reason) == (False, "action_proof_invalid")


def test_a_robot_grant_list_read_first_that_ends_while_a_later_one_is_read_is_refused():
    from test_ros2_action_gate import grant_for, granted_gate, new_planner, request_under
    from vouch.delegation.grants import grant_chain
    from vouch_ros2 import grants as grant_rules

    clock = Clock()
    core, info, operator, supervisor, _ = granted_gate()
    delegate, _, _ = new_planner()
    verifier = core.request_verifier
    verifier._now = clock
    first_url, later_url = STATUS_URL + "/operator", STATUS_URL + "/supervisor"
    first = operator.sign_status_list(
        StatusList(status_list_id=first_url), valid_seconds=10, valid_from=clock.start
    )
    later = supervisor.sign_status_list(StatusList(status_list_id=later_url))
    read_later = Slow(clock, lambda url: later)
    published = {first_url: lambda url: first, later_url: read_later}
    verifier.status_source = type(
        "Lists", (), {"get": staticmethod(lambda url: published[url](url))}
    )()
    root = grant_for(
        operator,
        supervisor,
        info["did"],
        credential_status=build_status_list_entry(
            status_list_credential=first_url, status_list_index=0
        ),
    )
    sub = supervisor.sign(
        intent={
            "action": "actuate",
            "target": info["did"],
            "resource": "ros2:actuator/action",
            "delegatee": delegate.get_did(),
        },
        valid_seconds=1800,
        parent_credential=root,
        credential_status=build_status_list_entry(
            status_list_credential=later_url, status_list_index=0
        ),
    )
    chain = grant_chain(root, sub)

    def check() -> Any:
        return verifier.check(request_under(delegate, info["did"], chain))

    clock.at(10 + SKEW - 1)
    read_later.to = 10 + SKEW
    action, reasons, _ = check()
    assert action is not None and reasons == [], reasons
    clock.at(10 + SKEW - 1)
    read_later.to = 10 + SKEW + 1
    action, reasons, _ = check()
    assert read_later.asked == 2
    assert (action, reasons) == (None, [grant_rules.GRANT_STATUS_INVALID])


def test_the_robot_gate_uses_the_same_list_end_rule_as_the_verifier():
    import test_ros2_action_gate  # noqa: F401 - puts vouch_ros2 on the path
    from vouch_ros2.core import _list_end_ns
    from vouch.verifier import _status_ends

    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    at = lambda s: timefmt.format_protocol_time(start + timedelta(seconds=s))  # noqa: E731
    lists = {
        "a": {"validUntil": at(100), "proof": {"expires": at(50)}},
        "b": {"validUntil": at(200), "proof": [{"expires": at(300)}, {}]},
        "c": {"proof": {}},
        "d": {"validUntil": "not a time"},
        "e": {"validUntil": at(200), "proof": [{"expires": 7}]},
        "f": "not a list",
    }
    for skew in (0, SKEW):
        robot = {url: _list_end_ns(held, skew) for url, held in lists.items()}
        assert {url: end for url, end in robot.items() if end is not None} == _status_ends(
            lists, skew
        )


def test_verify_under_a_policy_with_rules_when_the_store_is_slow(clock):
    """Under a policy's rules the credential is marked after the rules allow
    it: a credential that ends while the store answers is refused there too."""
    from _rules_kit import Rules

    did, agent = identity()
    rules = Rules(target=TARGET, issuers=[did]).allow("read_events", resource="calendar/*")
    store = Forgetful(clock)
    slow = Slow(clock, store.check_and_mark_sync)
    store.check_and_mark_sync = slow  # type: ignore[method-assign]
    credential = signed(agent, clock)
    check = lambda: vouch.verify(credential, policy=rules, replay_store=store)  # noqa: E731
    first, during, _ = twice(clock, check, slow)
    assert first.valid, first.reason
    assert (during.valid, during.reason) == (False, REASON_REPLAYED)
    clock.at(0)
    credential = signed(agent, clock)
    first, during, _ = twice(clock, check, slow, to=FORGOTTEN)
    assert first.valid, first.reason
    assert (during.valid, during.reason) == (False, "the credential expired")
