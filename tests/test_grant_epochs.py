"""Grant epochs at the guard: a grant ends when its delegate's epoch moves on.

A grant records the authority epoch its delegate held when it was issued
(``intent.delegateeEpoch``). A guard that knows the delegate's epochs accepts
a delegated call only when they are equal. Everything a refusal could cost is
checked too: a refused call marks nothing used and runs no adapter hook.
"""

from __future__ import annotations

import contextvars
import copy
import json
from dataclasses import replace
from pathlib import Path

import pytest

from vouch import Signer, generate_identity, grant_chain
from vouch.exceptions import PolicyError
from vouch.guard import GRANT_EPOCH_KEY, AuthorityFacts, Call, Guard
from vouch.guard._engine import DETAIL_GRANT_EPOCH, REASON_AUTHORITY
from vouch.guard._epochs import SourceEpochs, grant_epoch_refusal
from vouch.policy import Policy, load_policy
from vouch.policy._revoked import RevokedList
from vouch.replay import MemoryNonceTracker
from vouch.status.authority import AuthorityEpochs, sign_authority_state

VECTOR = Path(__file__).resolve().parent.parent / "test-vectors" / "grant-epoch" / "vector.json"
TOOL = "tool-call"


def _signer() -> Signer:
    ident = generate_identity()
    return Signer(private_key=ident.private_key_jwk, did=ident.did)


# -- the shared vector ----------------------------------------------------------


def _vector_cases():
    return json.loads(VECTOR.read_text(encoding="utf-8"))["cases"]


@pytest.mark.parametrize("case", _vector_cases(), ids=lambda c: c["name"])
def test_the_shared_grant_epoch_vector(case):
    epochs = case["epochs"]

    def epoch_of(did):
        if case["source_fails"]:
            raise RuntimeError("down")
        return epochs.get(did)

    note = grant_epoch_refusal([(x["subject"], x["intent"]) for x in case["links"]], epoch_of)
    if "expected_code" in case:
        assert note is not None and note.split(":", 1)[0] == case["expected_code"]
    else:
        assert note == case["expected"]


class Stopping:
    """A server with a revoked list, and an authority that says epochs."""

    def __init__(self, folder):
        self.w = World()
        self.file, self.list = folder / "vouch-policy.json", folder / "vouch-revoked.json"
        text = {
            **{"version": 1, "target": "t", "trust": {"roots": [self.w.owner.did]}},
            "checks": {"chain": "required"},
            "rules": [{"did": "*", "allow": [{"action": "pay", "resource": "tool-call/**"}]}],
        }
        self.file.write_text(json.dumps(text))
        self.stop()
        for one in (self.file, self.list):
            one.chmod(0o600)
        self.authority, self.other = _signer(), _signer()
        self.trusted = {
            one.did: one.get_public_key_multikey() for one in (self.authority, self.other)
        }

    def stop(self, *dids):
        entries = [{"did": did} for did in dids]
        self.list.write_text(json.dumps({"version": 1, "revoked": entries}))

    def guard(self, **options):
        policy = load_policy(str(self.file), env={})
        return Guard(policy, replay_store=MemoryNonceTracker(), **options)

    def chain(self, epoch):
        w = self.w
        intent = {"action": "pay", "target": "t", "resource": TOOL, "delegatee": w.worker.did}
        intent[GRANT_EPOCH_KEY] = epoch
        grant = w.gov.sign(intent, valid_seconds=600, parent_credential=w.standing)
        return grant_chain(w.standing, grant)

    def ask(self, guard, chain):
        call = {"action": "pay", "target": "t", "resource": f"{TOOL}/x"}
        signed = self.w.worker.sign(call, parent_credential=chain)
        decision = guard.check(signed, Call("pay", f"{TOOL}/x"))
        return "allowed" if decision.allowed else decision.note

    def state(self, authority, epoch):
        return sign_authority_state(authority, epoch, subject_did=self.w.worker.did)


def test_a_grant_is_not_let_in_on_a_revoked_authority_s_word(tmp_path):
    s = Stopping(tmp_path)
    epochs = AuthorityEpochs(s.trusted)
    guards = [s.guard(**{by: epochs}) for by in ("authority_source", "epochs")]
    chain = s.chain(5)
    epochs.publish(s.state(s.authority, 5))
    assert [s.ask(guard, chain) for guard in guards] == ["allowed"] * 2
    s.stop(s.authority.did)
    assert [s.ask(guard, chain) for guard in guards] == ["authority_epoch_unknown"] * 2
    s.stop("did:web:x.example")
    assert [s.ask(guard, chain) for guard in guards] == ["allowed"] * 2


def test_a_call_is_decided_on_one_reading_of_the_revoked_list(tmp_path, monkeypatch):
    """The list may be written again while a call is checked: never half of
    one reading and half of another."""
    s = Stopping(tmp_path)
    epochs = AuthorityEpochs(s.trusted)
    epochs.publish(s.state(s.authority, 5))
    guard, chain, real, reads = s.guard(authority_source=epochs), s.chain(5), RevokedList.text, []

    def text(self):
        reads.append(real(self))
        return reads[-1] if len(reads) == 1 else ""  # half written

    monkeypatch.setattr(RevokedList, "text", text)
    assert s.ask(guard, chain) == "allowed" and len(reads) == 1


def test_a_stopped_authority_does_not_count_inside_a_source_of_your_own(tmp_path):
    s = Stopping(tmp_path)
    epochs = AuthorityEpochs(s.trusted)

    def asks_it(issuer, live_pass):
        return replace(epochs(issuer, live_pass), live_cosign_ok=True)

    class WithCosign(AuthorityEpochs):
        def __call__(self, issuer, live_pass):
            return replace(super().__call__(issuer, live_pass), live_cosign_ok=True)

    class WithEpoch(AuthorityEpochs):
        def epoch(self, did):
            return max(super().epoch(did) or 0, 1)

    cosign, own = WithCosign(s.trusted), WithEpoch(s.trusted)
    sources = [
        ("epochs", epochs),
        ("authority_source", epochs),
        ("epochs", SourceEpochs(asks_it)),
        ("epochs", cosign),
        ("authority_source", cosign),
        ("epochs", own),
        ("authority_source", own),
    ]
    for source in (epochs, cosign, own):
        source.publish(s.state(s.authority, 9))
        source.publish(s.state(s.other, 3))
    guards = [s.guard(**{by: source}) for by, source in sources]
    assert {s.ask(guard, s.chain(9)) for guard in guards} == {"allowed"}
    s.stop(s.authority.did)
    ahead = "grant_epoch_ahead:grant=9,current=3"
    assert {s.ask(guard, s.chain(9)) for guard in guards} == {ahead}
    assert {s.ask(guard, s.chain(3)) for guard in guards} == {"allowed"}
    # Only while that guard asks.
    assert epochs.epoch(s.w.worker.did) == 9 and asks_it(s.w.worker.did, None).live_cosign_ok


def test_who_is_left_out_holds_for_one_question_of_one_guard(tmp_path):
    s = Stopping(tmp_path)
    epochs = AuthorityEpochs(s.trusted)
    epochs.publish(s.state(s.authority, 9))
    third = s.state(s.other, 3)
    stopped = s.authority.did

    # What publish answers follows the list of the guard that asks.
    class Fetches:
        def epoch(self, did):
            return epochs.publish(third)

    guard = s.guard(epochs=Fetches())
    s.stop(stopped)
    assert s.ask(guard, s.chain(3)) == "allowed"
    assert epochs.publish(third) == 9

    # A guard inside a source goes by its own list, and this one has none.
    inner, said = s.w.guard(epochs=epochs), []

    class AsksAnother:
        def epoch(self, did):
            said.append((_check(inner, s.w.call(s.chain(9))), epochs.epoch(did)))
            return said[-1][1]

    guard = s.guard(epochs=AsksAnother())
    assert s.ask(guard, s.chain(3)) == "allowed"
    assert [(inside.allowed, epoch) for inside, epoch in said] == [(True, 3)]

    # Work that a source leaves running is asked for no call.
    left = []

    class LeavesWork:
        def epoch(self, did):
            left.append(contextvars.copy_context())
            if len(left) > 1:
                raise KeyError(did)
            return epochs.epoch(did)

    guard = s.guard(epochs=LeavesWork())
    assert s.ask(guard, s.chain(3)) == "allowed"
    assert s.ask(guard, s.chain(3)) == "epoch_source_failed:KeyError"
    assert [one.run(epochs.epoch, s.w.worker.did) for one in left] == [9, 9]
    assert epochs.epoch(s.w.worker.did) == 9


def test_a_source_that_learns_of_epochs_elsewhere_too_is_asked_as_it_is(tmp_path):
    s = Stopping(tmp_path)

    class Shared(AuthorityEpochs):
        known = 2

        def epoch(self, did):
            return max(super().epoch(did) or 0, self.known)

    epochs = Shared(s.trusted)
    epochs.publish(s.state(s.authority, 2))
    s.stop("did:web:x.example")
    guards = [s.guard(**{by: epochs}) for by in ("authority_source", "epochs")]
    assert [s.ask(guard, s.chain(2)) for guard in guards] == ["allowed"] * 2
    Shared.known = 3  # said to another worker of this server
    assert epochs(s.w.worker.did, None).last_seen_epoch == 3
    stale = "grant_epoch_stale:grant=2,current=3"
    assert [s.ask(guard, s.chain(2)) for guard in guards] == [stale] * 2


def test_a_source_that_is_only_a_function_can_leave_an_authority_out(tmp_path):
    s = Stopping(tmp_path)
    said = {s.authority.did: 5, s.other.did: 3}

    class Mine:
        def __init__(self, is_revoked=lambda did: False):
            self.is_revoked = is_revoked

        def __call__(self, issuer, live_pass):
            counts = [epoch for by, epoch in said.items() if not self.is_revoked(by)]
            return AuthorityFacts(last_seen_epoch=max(counts, default=None))

        def without_revoked(self, is_revoked):
            return Mine(is_revoked)

    epochs = SourceEpochs(Mine())
    guard = s.guard(epochs=epochs)
    assert s.ask(guard, s.chain(5)) == "allowed"
    s.stop(s.authority.did)
    assert s.ask(guard, s.chain(5)) == "grant_epoch_ahead:grant=5,current=3"
    assert s.ask(guard, s.chain(3)) == "allowed"
    plain = SourceEpochs(lambda issuer, live_pass: AuthorityFacts(last_seen_epoch=5))
    assert plain.without_revoked(lambda did: True).epoch("did:web:a.example") == 5


# -- a world: an owner, a governor holding a standing grant, a worker -----------


class World:
    def __init__(self):
        self.owner, self.gov, self.worker = _signer(), _signer(), _signer()
        self.standing = self.owner.sign(
            intent={"action": "pay", "target": "t", "resource": TOOL, "delegatee": self.gov.did},
            valid_seconds=3600,
        )
        self.epochs = AuthorityEpochs(
            {
                self.gov.did: self.gov.get_public_key_multikey(),
                self.owner.did: self.owner.get_public_key_multikey(),
            }
        )

    def policy(self, tiers=None, chain=True):
        doc = {
            "version": 1,
            "target": "t",
            "trust": {"roots": [self.owner.did]},
            "checks": {"chain": "required" if chain else "optional"},
            "rules": [{"did": "*", "allow": [{"action": "pay", "resource": f"{TOOL}/**"}]}],
        }
        if tiers:
            doc["freshness"] = {"tiers": tiers}
        return Policy.from_dict(doc)

    def guard(self, **options):
        policy = self.policy(options.pop("tiers", None), options.pop("chain", True))
        return Guard(policy, replay_store=MemoryNonceTracker(), **options)

    def publish(self, epoch, subject=None, authority=None):
        state = sign_authority_state(
            authority or self.gov, epoch, subject_did=subject or self.worker.did
        )
        return self.epochs.publish(state)

    def task(self, *, standing=None, **epoch):
        intent = {"action": "pay", "target": "t", "resource": TOOL, "delegatee": self.worker.did}
        if "epoch" in epoch:
            intent[GRANT_EPOCH_KEY] = epoch["epoch"]
        parent = standing or self.standing
        grant = self.gov.sign(intent=intent, valid_seconds=600, parent_credential=parent)
        return grant_chain(parent, grant)

    def call(self, chain, name="x"):
        intent = {"action": "pay", "target": "t", "resource": f"{TOOL}/{name}"}
        return self.worker.sign(intent=intent, parent_credential=chain)


def _check(guard, credential, name="x"):
    return guard.check(credential, Call("pay", f"{TOOL}/{name}"))


@pytest.fixture
def w():
    return World()


# -- off unless asked, or unless the authority source serves epochs -------------


def test_a_guard_with_nothing_live_does_not_check_grant_epochs(w):
    guard = w.guard()
    assert _check(guard, w.call(w.task())).allowed
    assert _check(guard, w.call(w.task(epoch=7), "y"), "y").allowed


def test_epochs_given_refuses_a_grant_that_records_none(w):
    w.publish(0)
    decision = _check(w.guard(epochs=w.epochs), w.call(w.task()))
    assert (decision.allowed, decision.reason, decision.detail, decision.note) == (
        False,
        REASON_AUTHORITY,
        DETAIL_GRANT_EPOCH,
        "grant_epoch_missing",
    )


def test_an_authority_source_that_serves_epochs_turns_it_on_with_no_opt_out(w):
    w.publish(0)
    guard = w.guard(authority_source=w.epochs)  # epochs= not given: on anyway
    assert _check(guard, w.call(w.task())).note == "grant_epoch_missing"
    assert _check(guard, w.call(w.task(epoch=0), "y"), "y").allowed


def test_a_source_without_epoch_is_used_when_a_tier_checks_the_epoch(w):
    def source(issuer, live_pass):
        return AuthorityFacts(last_seen_epoch=2 if issuer == w.worker.did else None)

    tiers = {"critical": {"authority": {"enforceEpoch": True, "requireLiveCosign": False}}}
    guard = w.guard(authority_source=source, tiers=tiers)
    assert _check(guard, w.call(w.task(epoch=1))).note == "grant_epoch_stale:grant=1,current=2"
    assert _check(guard, w.call(w.task(epoch=2), "y"), "y").allowed


def test_a_source_that_serves_no_epochs_leaves_it_off(w):
    # An authority source used only for equivocation proofs, say.
    guard = w.guard(authority_source=lambda issuer, live_pass: AuthorityFacts())
    assert _check(guard, w.call(w.task())).allowed


def test_epochs_must_answer_epoch(w):
    with pytest.raises(PolicyError):
        w.guard(epochs=lambda did: 0)
    with pytest.raises(PolicyError):
        w.guard(epochs={"did": 0})


# -- strict equality --------------------------------------------------------------


@pytest.mark.parametrize(
    "recorded, note",
    [
        (0, None),
        (1, "grant_epoch_ahead:grant=1,current=0"),
        ("0", "grant_epoch_malformed"),
        (True, "grant_epoch_malformed"),
        (-1, "grant_epoch_malformed"),
        (0.5, "grant_epoch_malformed"),
        (None, "grant_epoch_malformed"),
        (2**53, "grant_epoch_malformed"),
    ],
)
def test_only_the_known_epoch_passes(w, recorded, note):
    w.publish(0)
    decision = _check(w.guard(epochs=w.epochs), w.call(w.task(epoch=recorded)))
    assert decision.allowed is (note is None)
    assert decision.note == note


def test_a_cancel_ends_every_older_grant_and_an_old_state_never_reopens_it(w):
    w.publish(0)
    guard = w.guard(epochs=w.epochs)
    old = [w.task(epoch=0) for _ in range(3)]
    assert _check(guard, w.call(old[0], "a"), "a").allowed
    assert w.publish(1) == 1
    assert w.publish(0) == 1  # an older state sent again changes nothing
    for i, chain in enumerate(old):
        decision = _check(guard, w.call(chain, f"b{i}"), f"b{i}")
        assert decision.note == "grant_epoch_stale:grant=0,current=1"
    assert _check(guard, w.call(w.task(epoch=1), "c"), "c").allowed


def test_a_worker_the_guard_never_heard_of_is_refused(w):
    decision = _check(w.guard(epochs=w.epochs), w.call(w.task(epoch=0)))
    assert decision.note == "authority_epoch_unknown"


def test_a_source_that_cannot_answer_refuses(w):
    class Down:
        def epoch(self, did):
            raise ConnectionError("unreachable")

    decision = _check(w.guard(epochs=Down()), w.call(w.task(epoch=0)))
    assert decision.note == "epoch_source_failed:ConnectionError"


def test_a_state_from_an_untrusted_authority_is_not_kept(w):
    with pytest.raises(ValueError):
        w.publish(5, authority=_signer())
    assert w.epochs.epoch(w.worker.did) is None


def test_the_epoch_cannot_be_edited_after_signing(w):
    w.publish(0)
    credential = w.call(w.task(epoch=1))
    edited = copy.deepcopy(credential)
    grant = edited["credentialSubject"]["delegationChain"][-1]["parentCredential"]
    grant["credentialSubject"]["intent"][GRANT_EPOCH_KEY] = 0
    decision = _check(w.guard(epochs=w.epochs), edited)
    assert not decision.allowed and decision.reason != REASON_AUTHORITY  # the signature


def test_a_call_with_no_chain_has_no_grant_to_end(w):
    w.publish(0)
    direct = w.owner.sign(intent={"action": "pay", "target": "t", "resource": f"{TOOL}/x"})
    assert _check(w.guard(epochs=w.epochs, chain=False), direct).allowed


def test_every_tier_checks_it(w):
    w.publish(0)
    w.publish(1)
    tiers = {"routine": {"authority": {"enforceEpoch": False, "requireLiveCosign": False}}}
    guard = w.guard(epochs=w.epochs, tiers=tiers)
    assert _check(guard, w.call(w.task(epoch=0))).note == "grant_epoch_stale:grant=0,current=1"


def test_an_earlier_grant_that_records_an_epoch_is_checked_too(w):
    w.publish(0)
    w.publish(0, subject=w.gov.did, authority=w.owner)
    standing = w.owner.sign(
        intent={
            "action": "pay",
            "target": "t",
            "resource": TOOL,
            "delegatee": w.gov.did,
            GRANT_EPOCH_KEY: 0,
        },
        valid_seconds=3600,
    )
    guard = w.guard(epochs=w.epochs)
    assert _check(guard, w.call(w.task(standing=standing, epoch=0), "a"), "a").allowed
    w.publish(1, subject=w.gov.did, authority=w.owner)  # the governor's own authority ends
    decision = _check(guard, w.call(w.task(standing=standing, epoch=0), "b"), "b")
    assert decision.note == "grant_epoch_stale:link=0,grant=0,current=1"


# -- a refusal costs nothing -------------------------------------------------------


def test_a_refused_ahead_call_uses_nothing_and_runs_once_the_guard_catches_up(w):
    w.publish(0)
    guard = w.guard(epochs=w.epochs)
    counted = []
    credential = w.call(w.task(epoch=1))  # issued under an epoch this guard has not seen
    first = guard._checked(credential, Call("pay", f"{TOOL}/x"), then=lambda *_: counted.append(1))
    assert first.note == "grant_epoch_ahead:grant=1,current=0" and counted == []
    w.publish(1)
    again = guard._checked(credential, Call("pay", f"{TOOL}/x"), then=lambda *_: counted.append(1))
    assert again.allowed and counted == [1]  # the same call, accepted, counted once
    replay = guard._checked(credential, Call("pay", f"{TOOL}/x"), then=lambda *_: counted.append(1))
    assert not replay.allowed and replay.reason == "credential already used"


# -- the reference source ------------------------------------------------------------


def test_the_reference_source_answers_the_guard(w):
    assert w.publish(2) == 2
    state = sign_authority_state(w.gov, 3, subject_did=w.worker.did)
    assert w.epochs.publish(state) == 3
    from vouch.status.authority import authority_state_digest

    live_pass = {"credentialSubject": {"authorityStateDigest": authority_state_digest(state)}}
    facts = w.epochs(w.worker.did, live_pass)
    assert (facts.last_seen_epoch, facts.state) == (3, state)
    assert w.epochs(w.worker.did, None).state is None
    assert w.epochs.epoch(w.owner.did) is None
    with pytest.raises(ValueError):
        AuthorityEpochs({})
