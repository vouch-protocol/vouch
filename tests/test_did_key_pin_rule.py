"""A did:key issuer is trusted only when the caller pins it or lists it.

A did:key carries its own public key, so anyone can make one in a moment and
sign with it. Given no key source, the verifiers refuse such a credential
unless the caller passed its key, named it through a key resolver or trusted
keys, or listed its DID in the trusted roots.
"""

import asyncio

import pytest

import vouch
from vouch import Signer, Verifier, generate_identity
from vouch.credential import Credential
from vouch.verifier import REASON_UNPINNED_DID_KEY

INTENT = {"action": "read", "target": "calendar", "resource": "calendar/alice"}


def _did_key_signer() -> Signer:
    return Signer.from_keypair(generate_identity())


@pytest.fixture
def stranger():
    signer = _did_key_signer()
    assert signer.did.startswith("did:key:z6Mk")
    return signer


def test_every_public_verifier_refuses_an_unnamed_did_key(stranger):
    cred = stranger.sign(intent=INTENT)
    outcomes = [
        vouch.verify(cred, replay_store=False),
        Verifier.verify(cred, replay_store=False),
        Verifier(replay_store=False).check_vouch_credential(cred),
        asyncio.run(Verifier.averify(cred, replay_store=False)),
    ]
    for outcome in outcomes:
        assert outcome.valid is False
        assert outcome.passport is None
        assert outcome.reason == REASON_UNPINNED_DID_KEY
    ok, passport = Credential(cred).verify()
    assert ok is False and passport is None


def test_the_refusal_says_how_to_pin_it():
    assert "pass its key" in REASON_UNPINNED_DID_KEY
    assert "trusted roots" in REASON_UNPINNED_DID_KEY


@pytest.mark.parametrize("how", ["public_key", "key_resolver", "trusted_roots", "instance_roots"])
def test_a_named_did_key_verifies(stranger, how):
    cred = stranger.sign(intent=INTENT)
    if how == "public_key":
        outcome = vouch.verify(cred, stranger.get_public_key_multikey(), replay_store=False)
    elif how == "key_resolver":
        keys = {stranger.did: stranger.get_public_key_multikey()}
        outcome = vouch.verify(cred, key_resolver=keys.get, replay_store=False)
    elif how == "trusted_roots":
        outcome = vouch.verify(cred, trusted_roots=[stranger.did], replay_store=False)
    else:
        verifier = Verifier(
            trusted_roots={stranger.did: stranger.get_public_key_jwk()}, replay_store=False
        )
        outcome = verifier.check_vouch_credential(cred)
    assert outcome.valid is True, outcome.reason
    assert outcome.passport.iss == stranger.did


def test_naming_another_did_does_not_pin_this_one(stranger):
    friend = _did_key_signer()
    cred = stranger.sign(intent=INTENT)
    keys = {friend.did: friend.get_public_key_multikey()}
    assert vouch.verify(cred, key_resolver=keys.get, replay_store=False).reason == (
        REASON_UNPINNED_DID_KEY
    )
    # Listing a different root refuses too (a chainless credential only from a root).
    assert vouch.verify(cred, trusted_roots=[friend.did], replay_store=False).valid is False


def test_a_resolver_that_fails_pins_nothing(stranger):
    cred = stranger.sign(intent=INTENT)

    def broken(did):
        raise RuntimeError("down")

    assert vouch.verify(cred, key_resolver=broken, replay_store=False).reason == (
        REASON_UNPINNED_DID_KEY
    )


def test_a_relabelled_credential_is_still_refused_when_pinned(stranger):
    """Pinning one DID never lets a credential signed by another key through."""
    forger = _did_key_signer()
    forged = forger.sign(intent=INTENT)
    forged["issuer"] = stranger.did
    forged["credentialSubject"]["id"] = stranger.did
    ok, _ = vouch.verify(forged, trusted_roots=[stranger.did], replay_store=False)
    assert ok is False


def test_a_tampered_credential_is_refused_when_pinned(stranger):
    cred = stranger.sign(intent=INTENT)
    cred["credentialSubject"]["intent"]["resource"] = "calendar/bob"
    assert vouch.verify(cred, trusted_roots=[stranger.did], replay_store=False).valid is False


def test_a_refused_credential_is_not_marked_used(stranger):
    """The pin check runs before replay marking, so the refusal costs nothing."""
    from vouch.replay import MemoryNonceTracker

    store = MemoryNonceTracker()
    cred = stranger.sign(intent=INTENT)
    assert vouch.verify(cred, replay_store=store).reason == REASON_UNPINNED_DID_KEY
    assert vouch.verify(cred, trusted_roots=[stranger.did], replay_store=store).valid is True
    replayed = vouch.verify(cred, trusted_roots=[stranger.did], replay_store=store)
    assert replayed.reason == "this credential was already used"


def test_a_policy_that_names_the_issuer_pins_it(stranger):
    cred = stranger.sign(intent=INTENT)
    named = {"version": 1, "trust": {"issuers": [stranger.did]}}
    assert vouch.verify(cred, policy=named, replay_store=False).valid is True
    anyone = {"version": 1, "trust": {"allowAnyIssuer": True}}
    assert vouch.verify(cred, policy=anyone, replay_store=False).valid is True


def test_the_rule_can_be_turned_off_by_code_that_decides_trust_itself(stranger):
    cred = stranger.sign(intent=INTENT)
    outcome = vouch.verify(cred, replay_store=False, require_pinned_did_key=False)
    assert outcome.valid is True
    outcome = Verifier(replay_store=False).check_vouch_credential(
        cred, require_pinned_did_key=False
    )
    assert outcome.valid is True
