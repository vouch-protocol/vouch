"""``helper(...)`` and ``sign_call(...)`` take ``post_quantum`` as ``sign``
and ``delegate`` do, with Ed25519 alone by default, both proofs with True,
and anything else refused before a key is used.

A swarm's helpers are made at run time, so no guard can pin their ML-DSA
keys. The working setup is the guard's default policy with the owner pinned
with both keys: the owner's card carries both proofs, checked under those
keys, and a call under that card may carry the Ed25519 proof alone. Every
other call keeps the post-quantum default. A refused call from a did:key the
policy trusts with no ML-DSA pin gets a log note that says how to pin it.
"""

from __future__ import annotations

import copy
from typing import Any, Dict, List, Tuple

import pytest

from vouch import AgentIdentity, Guard
from vouch.crypto import data_integrity
from vouch.guard import Call
from vouch.guard._engine import (
    DETAIL_FAILED,
    NOTE_JOB_CALL_ED25519_ALONE,
    NOTE_NO_MLDSA_PIN,
    REASON_DID_NOT_VERIFY,
)
from vouch.job import MemoryJobStore
from vouch.policy import Rules

pytestmark = pytest.mark.post_quantum_default

TARGET = "shop"
TOOLS = [{"name": "look_up_customer", "arguments": ["customer_id"]}]
PROMPT = "Look up 20 customers"


@pytest.fixture(autouse=True)
def _own_home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("VOUCH_DIR", str(tmp_path / ".vouch"))
    monkeypatch.delenv("VOUCH_GRANT", raising=False)


def _job() -> Tuple[AgentIdentity, AgentIdentity, Dict[str, Any], MemoryJobStore]:
    owner = AgentIdentity(persist=False)
    lead = AgentIdentity(persist=False)
    store = MemoryJobStore()
    card = owner.job_card(
        PROMPT,
        to=lead.did,
        tools=TOOLS,
        target=TARGET,
        approve=lambda screen, body: True,
        store=store,
    )
    return owner, lead, card, store


def _suites(doc: Dict[str, Any]) -> List[str]:
    proof = doc["proof"]
    return [p["cryptosuite"] for p in (proof if isinstance(proof, list) else [proof])]


def _pin(who: AgentIdentity) -> Dict[str, str]:
    signer = who.signer
    return {
        "ed25519": signer.get_public_key_multikey(),
        "mldsa": signer.public_key_mldsa_multikey(),
    }


def _guard(
    owner: AgentIdentity,
    store: MemoryJobStore,
    pin: Any = "both",
    roots: Tuple[str, ...] = (),
) -> Guard:
    """The default policy: the owner a root, pinned with ``pin`` ("both" for
    both of its own keys, None for no pin, or a dict of keys)."""
    rules = Rules(target=TARGET, roots=[owner.did, *roots])
    if pin == "both":
        rules = rules.trust_key(owner)
    elif pin is not None:
        rules = rules.trust_key(owner.did, pin["ed25519"], pin.get("mldsa"))
    rules = rules.allow("look_up_customer", resource="job:*/*")
    rules = rules.allow("look_up_customer", resource="customers/*")
    return Guard(rules, job_store=store)


def _no_pin_note(did: str) -> str:
    return (
        f"{NOTE_NO_MLDSA_PIN} {did}: a did:key names only its Ed25519 key. Pin its ML-DSA key "
        f'in trust.keys: "{did}": {{"ed25519": "{did[len("did:key:") :]}", '
        '"mldsa": "<its ML-DSA public key, starting with u>"}'
    )


def _denied(caplog: Any) -> List[str]:
    return [r.getMessage() for r in caplog.records if r.getMessage().startswith("DENY")]


def _under(card: Dict[str, Any], lead: AgentIdentity, made: Dict[str, Any]) -> Dict[str, Any]:
    """``made`` (a signed call) with ``card`` put in its chain, signed again
    by hand: an honest signer will not sign under a card that does not fit."""
    forged = copy.deepcopy(made["credential"])
    forged.pop("proof")
    forged["credentialSubject"]["delegationChain"][0]["parentCredential"] = card
    signer = lead._signer
    forged["proof"] = data_integrity.build_proof(
        forged, signer._credential_signer(), signer.verification_method_id()
    )
    return {**made, "credential": forged}


def test_helper_and_sign_call_sign_ed25519_alone_by_default():
    _, lead, card, _ = _job()
    helper = lead.helper(actions=["look_up_customer"], parent_credential=card)
    assert _suites(helper._held[-1]) == ["eddsa-jcs-2022"]
    # The card above it keeps the owner's two proofs.
    assert _suites(helper._held[0]) == ["eddsa-jcs-2022", "mldsa44-jcs-2024"]
    call = helper.sign_call("look_up_customer", customer_id="C1")
    assert _suites(call["credential"]) == ["eddsa-jcs-2022"]
    assert call["arguments"] == {"customer_id": "C1"}


def test_post_quantum_true_signs_the_grant_and_the_call_with_both_proofs():
    _, lead, card, _ = _job()
    helper = lead.helper(actions=["look_up_customer"], parent_credential=card, post_quantum=True)
    assert _suites(helper._held[-1]) == ["eddsa-jcs-2022", "mldsa44-jcs-2024"]
    call = helper.sign_call("look_up_customer", customer_id="C1", post_quantum=True)
    assert _suites(call["credential"]) == ["eddsa-jcs-2022", "mldsa44-jcs-2024"]
    # post_quantum is an option, never a tool argument.
    assert call["arguments"] == {"customer_id": "C1"}


@pytest.mark.parametrize("value", ["yes", 1, 0, None, "false"])
def test_post_quantum_takes_only_true_or_false(value):
    _, lead, card, _ = _job()
    with pytest.raises(ValueError, match="post_quantum is True or False"):
        lead.helper(actions=["look_up_customer"], parent_credential=card, post_quantum=value)
    # Refused before anything was kept: the lead still holds no card.
    assert lead._held is None
    with pytest.raises(ValueError, match="post_quantum is True or False"):
        lead.sign_call(
            "look_up_customer", parent_credential=card, customer_id="C1", post_quantum=value
        )
    assert lead._held is None


def test_helpers_work_under_the_default_policy_with_only_the_owner_pinned(caplog):
    owner, lead, card, store = _job()
    guard = _guard(owner, store)
    assert guard._policy.credential.require_post_quantum is True
    assert set(guard._policy.trust.keys) == {owner.did}
    helper = lead.helper(actions=["look_up_customer"], parent_credential=card)
    grand = helper.helper(actions=["look_up_customer"])
    for n, who in enumerate((lead, helper, grand)):
        made = who.sign_call("look_up_customer", customer_id=f"C{n}")
        assert _suites(made["credential"]) == ["eddsa-jcs-2022"]
        with caplog.at_level("INFO", logger="vouch.guard"):
            decision = guard.check_call(made)
        assert decision.allowed, decision
        # Said plainly, in the decision and in the log line.
        assert decision.note == NOTE_JOB_CALL_ED25519_ALONE
    allowed = [r.getMessage() for r in caplog.records if r.getMessage().startswith("ALLOW")]
    assert len(allowed) == 3
    assert all(f"[{NOTE_JOB_CALL_ED25519_ALONE}]" in line for line in allowed)


def test_an_ed25519_call_outside_any_card_is_refused_with_a_note_on_the_pin(caplog):
    """The narrow exception is for calls under a card only. A trusted did:key
    root with no ML-DSA pin gets a log note that names it and says how to
    pin it; the caller is told what it was told before."""
    owner, lead, _card, store = _job()
    guard = _guard(owner, store, roots=(lead.did,))
    plain = lead.sign(
        action="look_up_customer",
        target=TARGET,
        resource="customers/C1",
        post_quantum=False,
    )
    call = Call(action="look_up_customer", resource="customers/C1")
    with caplog.at_level("INFO", logger="vouch.guard"):
        decision = guard.check(plain, call)
    assert not decision.allowed
    assert (decision.reason, decision.detail) == (REASON_DID_NOT_VERIFY, DETAIL_FAILED)
    assert decision.note is not None and decision.note.startswith(NOTE_NO_MLDSA_PIN)
    assert lead.did in decision.note
    assert decision.note == _no_pin_note(lead.did)
    # The caller's refusal carries none of it.
    sent = decision.refusal("look_up_customer")
    assert NOTE_NO_MLDSA_PIN not in decision.refusal_text("look_up_customer")
    assert (sent["reason"], sent["detail"]) == (REASON_DID_NOT_VERIFY, DETAIL_FAILED)
    # The log line shows the note as written.
    assert any(f"[{_no_pin_note(lead.did)}]" in line for line in _denied(caplog))
    # Signed with both keys and the lead pinned too, the same call is fine:
    # the post-quantum default is what refused it.
    rules = Rules(target=TARGET, roots=[owner.did, lead.did]).trust_key(owner).trust_key(lead)
    pinned = Guard(rules.allow("look_up_customer", resource="customers/*"), job_store=store)
    both = lead.sign(action="look_up_customer", target=TARGET, resource="customers/C1")
    assert pinned.check(both, call).allowed


def test_no_pin_note_for_a_caller_the_policy_does_not_name():
    owner, _lead, _card, store = _job()
    stranger = AgentIdentity(persist=False)
    plain = stranger.sign(
        action="look_up_customer", target=TARGET, resource="customers/C1", post_quantum=False
    )
    decision = _guard(owner, store).check(
        plain, Call(action="look_up_customer", resource="customers/C1")
    )
    assert not decision.allowed
    assert not (decision.note or "").startswith(NOTE_NO_MLDSA_PIN)


@pytest.mark.parametrize("pin", ["none", "ed25519 alone", "another ml-dsa key"])
def test_a_helper_call_under_a_card_whose_owner_is_not_pinned_with_its_key_is_refused(pin, caplog):
    owner, lead, card, store = _job()
    stranger = AgentIdentity(persist=False)
    pins = {
        "none": None,
        "ed25519 alone": {"ed25519": _pin(owner)["ed25519"]},
        "another ml-dsa key": {**_pin(owner), "mldsa": _pin(stranger)["mldsa"]},
    }
    guard = _guard(owner, store, pin=pins[pin])
    helper = lead.helper(actions=["look_up_customer"], parent_credential=card)
    with caplog.at_level("INFO", logger="vouch.guard"):
        decision = guard.check_call(helper.sign_call("look_up_customer", customer_id="C1"))
    assert not decision.allowed, decision
    assert (decision.reason, decision.detail) == (REASON_DID_NOT_VERIFY, DETAIL_FAILED)
    if pin == "another ml-dsa key":
        # The owner has an ML-DSA pin, so no note about a missing one.
        assert not (decision.note or "").startswith(NOTE_NO_MLDSA_PIN)
    else:
        # The caller is not named by the policy; the card's owner is.
        assert decision.note == _no_pin_note(owner.did)
        assert any(f"[{_no_pin_note(owner.did)}]" in line for line in _denied(caplog))
    # The owner pinned with both keys: the same kind of call is fine.
    fine = _guard(owner, store)
    assert fine.check_call(helper.sign_call("look_up_customer", customer_id="C2")).allowed


def test_an_unpinned_agent_that_signs_both_proofs_is_refused():
    """Its ML-DSA key is not known, so its second proof cannot be checked."""
    owner, lead, card, store = _job()
    guard = _guard(owner, store)
    helper = lead.helper(actions=["look_up_customer"], parent_credential=card, post_quantum=True)
    made = helper.sign_call("look_up_customer", customer_id="C1", post_quantum=True)
    assert not guard.check_call(made).allowed
    both = lead.sign_call(
        "look_up_customer", parent_credential=card, customer_id="C2", post_quantum=True
    )
    assert not guard.check_call(both).allowed


def test_a_card_whose_ml_dsa_proof_was_taken_off_is_refused():
    owner, lead, card, store = _job()
    guard = _guard(owner, store)
    bare = dict(card)
    bare["proof"] = card["proof"][0]
    # An honest lead will not sign under it; a call made by hand still fails.
    with pytest.raises(ValueError):
        lead.sign_call("look_up_customer", parent_credential=bare, customer_id="C1")
    made = lead.sign_call("look_up_customer", parent_credential=card, customer_id="C1")
    assert guard.check_call(copy.deepcopy(made)).allowed
    again = lead.sign_call("look_up_customer", parent_credential=card, customer_id="C2")
    decision = guard.check_call(_under(bare, lead, again))
    assert not decision.allowed, decision


def test_a_card_that_names_another_ml_dsa_key_than_the_pin_lets_nothing_through():
    """The card is changed to name a stranger's key: the pin no longer fits
    it, so the call keeps the post-quantum default, and the owner's proofs
    of the card fail too."""
    owner, lead, card, store = _job()
    stranger = AgentIdentity(persist=False)
    swapped = copy.deepcopy(card)
    job = swapped["credentialSubject"]["intent"]["policy"]["job"]
    job["mldsaPublicKey"] = _pin(stranger)["mldsa"]
    made = lead.sign_call("look_up_customer", parent_credential=card, customer_id="C1")
    decision = _guard(owner, store).check_call(_under(swapped, lead, made))
    assert not decision.allowed, decision
