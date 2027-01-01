"""A job card's agent and every helper it makes sign with two keys, Ed25519
and ML-DSA, and a guard asks for both.

A helper is made while the job runs, so no guard can be told of it before.
The card names the ML-DSA key of the agent it is for, and each helper's grant
names the helper's, so the owner's two keys are all a guard has pinned. A key
that is named always needs its proof. When nothing names an agent's ML-DSA key,
as under a card for a DID alone, its Ed25519 proof is checked, under the card of
a pinned owner only, and the answer and the log name it. A refused call from a did:key the policy trusts with no ML-DSA pin
gets a log note that says how to pin it.
"""

from __future__ import annotations

import copy
import pickle
from typing import Any, Dict, List, Tuple

import pytest

from vouch import AgentIdentity, Guard, delegate, grant_chain, signed
from vouch.crypto import data_integrity_hybrid
from vouch.crypto.data_integrity_hybrid import build_proof_set
from vouch.guard import Call
from vouch.guard._engine import (
    DETAIL_FAILED,
    NOTE_GRANT_NAMES_NO_KEY,
    NOTE_JOB_CALL_ED25519_ALONE,
    NOTE_NO_MLDSA_PIN,
    NOTE_ONE_SIGNATURE,
    NOTE_ONLY_ED25519_CHECKED,
    REASON_DID_NOT_VERIFY,
)
from vouch.job import MemoryJobStore
from vouch.policy import Policy, Rules

pytestmark = pytest.mark.post_quantum_default

TARGET = "shop"
TOOLS = [{"name": "look_up_customer", "arguments": ["customer_id"]}]
PROMPT = "Look up 20 customers"


@pytest.fixture(autouse=True)
def _own_home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("VOUCH_DIR", str(tmp_path / ".vouch"))
    monkeypatch.delenv("VOUCH_GRANT", raising=False)


def _job(names: bool = True) -> Tuple[AgentIdentity, AgentIdentity, Dict[str, Any], MemoryJobStore]:
    """``names=False``: the card is for the lead's DID alone, as in 5.0.0."""
    owner = AgentIdentity(persist=False)
    lead = AgentIdentity(persist=False)
    store = MemoryJobStore()
    card = owner.job_card(
        PROMPT,
        to=lead if names else lead.did,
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
    more: Tuple[AgentIdentity, ...] = (),
    **credential: Any,
) -> Guard:
    """The default policy: the owner a root, pinned with ``pin`` ("both" for
    both of its own keys, None for no pin, or a dict of keys)."""
    rules = Rules(target=TARGET, roots=[owner.did, *roots])
    if pin == "both":
        rules = rules.trust_key(owner)
    elif pin is not None:
        rules = rules.trust_key(owner.did, pin["ed25519"], pin.get("mldsa"))
    for who in more:
        rules = rules.trust_key(who)
    rules = rules.allow("look_up_customer", resource="job:*/*")
    rules = rules.allow("look_up_customer", resource="customers/*")
    policy = rules.to_dict()
    policy["credential"] = {**policy.get("credential", {}), **credential}
    return Guard(Policy.from_dict(policy), job_store=store)


def _no_pin_note(did: str) -> str:
    return (
        f"{NOTE_NO_MLDSA_PIN} {did}: a did:key names only its Ed25519 key. Pin its ML-DSA key "
        f'in trust.keys: "{did}": {{"ed25519": "{did[len("did:key:") :]}", '
        '"mldsa": "<what vouch whoami --mldsa-key prints on the signer'
        "'s computer>\"}"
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
    forged["proof"] = build_proof_set(
        forged,
        ed25519_private_key=signer._raw_priv,
        ed25519_verification_method=signer.verification_method_id(),
        mldsa_secret_key=signer._mldsa_secret,
    )
    return {**made, "credential": forged}


BOTH, ONE = ["eddsa-jcs-2022", "mldsa44-jcs-2024"], ["eddsa-jcs-2022"]
ACTION = "look_up_customer"


def _intent(grant: Dict[str, Any]) -> Dict[str, Any]:
    return grant["credentialSubject"]["intent"]


def test_the_card_the_helpers_grant_and_the_call_have_both_signatures():
    owner, lead, card, _ = _job()
    helper = lead.helper(actions=[ACTION], parent_credential=card)
    grand = helper.helper(actions=[ACTION])
    assert [_suites(grant) for grant in grand._held] == [BOTH, BOTH, BOTH]
    # Each grant names the keys of the agent it is for, and nobody else's.
    for grant, who in zip(grand._held, (lead, helper, grand)):
        named = _intent(grant)
        assert named["delegatee"] == who.did
        assert named["delegateeKeys"] == {"mldsa": _pin(who)["mldsa"]}
    call = helper.sign_call(ACTION, customer_id="C1")
    assert _suites(call["credential"]) == BOTH
    assert call["arguments"] == {"customer_id": "C1"}
    # The card's screen shows the agent's DID and no key.
    shown = []
    owner.job_card(
        PROMPT,
        to=lead.agent_line,
        tools=TOOLS,
        target=TARGET,
        store=MemoryJobStore(),
        approve=lambda screen, body: shown.append(screen) or True,
    )
    assert _pin(lead)["mldsa"] not in shown[0]


def test_one_signature_is_a_choice_of_the_owner_and_of_each_signer():
    owner, lead, card, store = _job(names=False)
    helper = lead.helper(actions=[ACTION], parent_credential=card, post_quantum=False)
    assert _suites(helper._held[-1]) == ONE
    assert "delegateeKeys" not in _intent(helper._held[-1])
    # post_quantum is an option, never a tool argument.
    made = helper.sign_call(ACTION, customer_id="C1", post_quantum=False)
    assert _suites(made["credential"]) == ONE
    assert made["arguments"] == {"customer_id": "C1"}
    assert not _guard(owner, store, pin=None).check_call(made).allowed
    for guard in (_guard(owner, store), _guard(owner, store, requirePostQuantum=False)):
        decision = guard.check_call(made)
        assert decision.allowed, decision
        assert decision.note == NOTE_JOB_CALL_ED25519_ALONE
        assert decision.one_signature == (lead.did, helper.did)
        made = helper.sign_call(ACTION, customer_id="C2", post_quantum=False)


@pytest.mark.parametrize("value", ["yes", 1, 0, "false"])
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
    helper = lead.helper(actions=[ACTION], parent_credential=card)
    grand = helper.helper(actions=[ACTION])
    for n, (who, by) in enumerate(((lead, owner), (helper, lead), (grand, helper))):
        with caplog.at_level("INFO", logger="vouch.guard"):
            decision = guard.check_call(who.sign_call(ACTION, customer_id=f"C{n}"))
        assert decision.allowed, decision
        assert decision.note is None
        assert decision.passport.key_named_by == by.did
    allowed = [r.getMessage() for r in caplog.records if r.getMessage().startswith("ALLOW")]
    assert len(allowed) == 3
    assert not any(NOTE_JOB_CALL_ED25519_ALONE in line for line in allowed)


def test_a_call_or_a_grant_with_one_signature_is_refused_and_the_log_says_what_to_do(caplog):
    owner, lead, card, store = _job()
    guard = _guard(owner, store)
    helper = lead.helper(actions=[ACTION], parent_credential=card)
    older = lead.helper(actions=[ACTION], parent_credential=card, post_quantum=False)
    for made, what in (
        (helper.sign_call(ACTION, customer_id="C1", post_quantum=False), "the call"),
        (lead.sign_call(ACTION, customer_id="C1", post_quantum=False), "the call"),
        (older.sign_call(ACTION, customer_id="C1"), "a grant in its chain"),
    ):
        caplog.clear()
        with caplog.at_level("INFO", logger="vouch.guard"):
            decision = guard.check_call(made)
        assert not decision.allowed
        assert decision.note.startswith(f"{NOTE_ONE_SIGNATURE} {what} has Ed25519 alone")
        assert "5.1.0" in decision.note and "requirePostQuantum" in decision.note
        assert any(NOTE_ONE_SIGNATURE in line for line in _denied(caplog))
        # The caller is not told what this policy looks like.
        assert "requirePostQuantum" not in decision.refusal_text(ACTION)


def test_a_card_that_names_no_second_key_is_checked_on_ed25519_and_says_so(caplog):
    owner, lead, card, store = _job(names=False)
    guard = _guard(owner, store)
    with caplog.at_level("INFO", logger="vouch.guard"):
        taken = guard.check_call(lead.sign_call(ACTION, parent_credential=card, customer_id="C1"))
    assert taken.allowed and taken.one_signature == (lead.did,)
    assert taken.passport.key_named_by is None
    assert any(
        f"[{NOTE_ONLY_ED25519_CHECKED} {lead.did}]" in r.getMessage() for r in caplog.records
    )
    # A helper below it: the lead's grant names its key. Nobody here can check
    # the ML-DSA proof of that grant, but the key it names is asked for.
    helper = lead.helper(actions=[ACTION], parent_credential=card)
    below = guard.check_call(helper.sign_call(ACTION, customer_id="C2"))
    assert below.allowed and below.one_signature == (lead.did,)
    assert below.passport.key_named_by is None
    single = helper.sign_call(ACTION, customer_id="C5", post_quantum=False)
    assert not guard.check_call(single).allowed
    # The lead's key pinned here: both proofs of both of them are checked.
    pinned = _guard(owner, store, more=(lead,))
    for who, n in ((lead, 3), (helper, 4)):
        decision = pinned.check_call(who.sign_call(ACTION, customer_id=f"C{n}"))
        assert decision.allowed and decision.one_signature == () and decision.note is None


def test_a_grant_that_names_no_key_eases_the_checks_for_its_own_agent_alone():
    owner, lead, card, store = _job()
    helper = AgentIdentity(persist=False)
    grant = lead.delegate(to=helper.did, action=[ACTION], parent_credential=card)
    chain = grant_chain(card, grant)
    guard = _guard(owner, store)
    decision = guard.check_call(helper.sign_call(ACTION, parent_credential=chain, customer_id="C1"))
    assert decision.allowed and decision.one_signature == (helper.did,)
    # The lead's key is named by the card: its grant still needs both proofs.
    bare = copy.deepcopy(chain)
    bare[1]["proof"] = bare[1]["proof"][0]
    made = helper.sign_call(ACTION, parent_credential=chain, customer_id="C2")["credential"]
    forged = {k: v for k, v in made.items() if k != "proof"}
    forged["credentialSubject"]["delegationChain"][1]["parentCredential"] = bare[1]
    forged["proof"] = build_proof_set(
        forged,
        ed25519_private_key=helper._signer._raw_priv,
        ed25519_verification_method=helper._signer.verification_method_id(),
        mldsa_secret_key=helper._signer._mldsa_secret,
    )
    request = {"action": ACTION, "arguments": {"customer_id": "C2"}, "credential": forged}
    assert not guard.check_call(request).allowed


def test_a_helper_the_policy_names_needs_its_key_under_a_pinned_owners_card_too():
    """A grant that names no key is no way around a line of the policy's own."""
    owner, lead, card, store = _job()
    helper = AgentIdentity(persist=False)
    for to in (helper.did, helper):
        grant = lead.delegate(to=to, action=[ACTION], parent_credential=card)
        chain = grant_chain(card, grant)
        rules = Rules(target=TARGET, roots=[owner.did]).trust_key(owner)
        rules = rules.allow(ACTION, resource="job:*/*", did=helper.did)
        for both in (True, False):
            made = helper.sign_call(
                ACTION, parent_credential=chain, customer_id="C1", post_quantum=both
            )
            assert not Guard(rules, job_store=store).check_call(made).allowed
        made = helper.sign_call(ACTION, parent_credential=chain, customer_id="C1")
        pinned = Guard(rules.trust_key(helper), job_store=store)
        assert pinned.check_call(made).allowed


def test_no_card_and_no_pinned_owner_still_refuse_an_agent_whose_key_nobody_names(caplog):
    owner, lead, card, store = _job(names=False)
    made = lead.sign_call(ACTION, parent_credential=card, customer_id="C1")
    assert not _guard(owner, store, pin=None).check_call(made).allowed
    # An ordinary grant from the same pinned owner is no card.
    grant = owner.delegate(to=lead.did, action=[ACTION], target=TARGET, resource="customers")
    plain = lead.sign(
        action=ACTION, target=TARGET, resource="customers/C1", parent_credential=grant
    )
    with caplog.at_level("INFO", logger="vouch.guard"):
        refused = _guard(owner, store).check(plain, Call(ACTION, "customers/C1"))
    assert not refused.allowed
    assert refused.note.startswith(f"{NOTE_GRANT_NAMES_NO_KEY} {lead.did}")
    assert any(f"[{refused.note}]" in line for line in _denied(caplog))


def test_a_key_the_call_itself_names_never_counts():
    owner, lead, card, store = _job(names=False)
    guard = _guard(owner, store)
    intent = _intent(lead.sign_call(ACTION, parent_credential=card, customer_id="C1")["credential"])
    own = {"mldsa": _pin(lead)["mldsa"]}
    for more in ({"delegatee": lead.did, "delegateeKeys": own}, {"delegateeKeys": own}):
        try:
            made = lead.sign(intent={**intent, **more}, parent_credential=card)
        except ValueError:
            continue  # the signer refuses it already
        request = {"action": ACTION, "arguments": {"customer_id": "C1"}, "credential": made}
        decision = guard.check_call(request)
        # Checked on Ed25519, as with no name at all, and never said to be more.
        assert not decision.allowed or decision.one_signature == (lead.did,)


def test_a_helpers_ed25519_key_alone_is_not_enough_to_sign_as_the_helper():
    """Somebody with the helper's Ed25519 key and an ML-DSA key of its own."""
    owner, lead, card, store = _job()
    helper = AgentIdentity(persist=False, allow_key_export=True)
    grant = lead.delegate(to=helper, action=[ACTION], parent_credential=card)
    chain = grant_chain(card, grant)
    thief = AgentIdentity.load(helper.private_key_jwk, helper.did)
    thief.add_post_quantum_key()
    guard = _guard(owner, store)
    try:
        made = thief.sign_call(ACTION, parent_credential=chain, customer_id="C1")
    except ValueError:
        made = None  # the signer sees that the grant names another key
    assert made is None or not guard.check_call(made).allowed
    # Nor is one signature, under a policy that takes one: the key is named.
    alone = helper.sign_call(ACTION, parent_credential=chain, customer_id="C1", post_quantum=False)
    assert not guard.check_call(alone).allowed
    assert not _guard(owner, store, requirePostQuantum=False).check_call(alone).allowed
    assert guard.check_call(
        helper.sign_call(ACTION, parent_credential=chain, customer_id="C1")
    ).allowed


def test_an_ed25519_call_outside_any_card_is_refused_with_a_note_on_the_pin(caplog):
    """A trusted did:key root with no ML-DSA pin gets a log note that names it and says how to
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


def test_an_unpinned_lead_that_signs_both_proofs_is_taken_and_the_answer_says_so(caplog):
    """Its ML-DSA key is not known, so only its Ed25519 proof is checked."""
    owner, lead, card, store = _job(names=False)
    guard = _guard(owner, store)
    both = lead.sign_call(
        "look_up_customer", parent_credential=card, customer_id="C2", post_quantum=True
    )
    # An ML-DSA proof nobody checks changes nothing, and gives no second run.
    altered = copy.deepcopy(both)
    altered["credential"]["proof"][1]["proofValue"] = card["proof"][1]["proofValue"]
    with caplog.at_level("INFO", logger="vouch.guard"):
        decision = guard.check_call(both)
    assert decision.allowed, decision
    assert decision.one_signature == (lead.did,)
    # A copy keeps it, and it is no field: the decision has the shape it had.
    for again in (
        copy.copy(decision),
        copy.deepcopy(decision),
        pickle.loads(pickle.dumps(decision)),
    ):
        assert again == decision and again.one_signature == (lead.did,)
        assert again.note == decision.note
    assert "one_signature" not in vars(decision)
    assert decision.note == f"{NOTE_ONLY_ED25519_CHECKED} {lead.did}"
    assert any(f"[{decision.note}]" in r.getMessage() for r in caplog.records)
    assert not guard.check_call(altered).allowed
    stripped = copy.deepcopy(both)
    stripped["credential"]["proof"] = both["credential"]["proof"][0]
    assert not guard.check_call(stripped).allowed
    # A helper whose grant and call carry both, with its key named by the grant.
    helper = lead.helper(actions=["look_up_customer"], post_quantum=True)
    made = helper.sign_call("look_up_customer", customer_id="C1", post_quantum=True)
    decision = guard.check_call(made)
    assert decision.allowed and decision.one_signature == (lead.did,)


@pytest.mark.parametrize("both", [False, True])
@pytest.mark.parametrize("asks", ["the default", "no post-quantum", "the suite", "the lead's pin"])
def test_a_workload_binding_goes_by_the_proofs_that_were_checked(asks, both):
    """The guard checks the caller's SPIFFE ID. Under a pinned owner's card the
    Ed25519 proof decides for a lead whose ML-DSA key is not known, on its call
    and on its binding alike."""
    from vouch.identity import spiffe

    peer = "spiffe://example.org/lead"
    owner, lead, card, store = _job(names=False)
    policy: Dict[str, Any] = {
        "version": 1,
        "target": TARGET,
        "trust": {"roots": [owner.did], "keys": {owner.did: _pin(owner)}},
        "rules": [{"did": "*", "allow": [{"action": "look_up_customer", "resource": "job:*/*"}]}],
    }
    if asks == "the lead's pin":
        policy["trust"]["keys"][lead.did] = _pin(lead)
    if asks == "no post-quantum":
        policy["credential"] = {"requirePostQuantum": False}
    elif asks == "the suite":
        policy["credential"] = {"requireSuites": ["mldsa44-jcs-2024"]}

    def ask(signer: AgentIdentity, peer_spiffe_id: str = peer, two: bool = True) -> Any:
        binding = spiffe.issue_binding(signer.signer, peer, post_quantum=both)
        guard = Guard(
            Policy.from_dict(policy), job_store=store, spiffe=spiffe.SpiffeBindings([binding])
        )
        made = lead.sign_call(
            "look_up_customer", parent_credential=card, customer_id="C1", post_quantum=two
        )
        assert len(_suites(made["credential"])) == (2 if two else 1)
        return guard.check_call(made, peer_spiffe_id=peer_spiffe_id)

    decision = ask(lead)
    if asks == "the suite":
        assert not decision.allowed and decision.detail == DETAIL_FAILED
    elif asks == "the lead's pin":
        assert decision.allowed is both
        assert both or decision.detail == spiffe.DETAIL_BINDING_INVALID
    else:
        assert decision.allowed, decision
        assert decision.one_signature == (lead.did,)
        assert decision.note == f"{NOTE_ONLY_ED25519_CHECKED} {lead.did}"
        assert ask(lead, two=False).allowed
        assert not ask(lead, "spiffe://example.org/other").allowed
        assert not ask(owner).allowed  # there is no binding of the lead


@pytest.mark.parametrize("change", ["stripped", "swapped", "wrong key"])
def test_a_pinned_leads_ml_dsa_proof_is_always_checked(change):
    owner, lead, card, store = _job(names=False)
    rules = Rules(target=TARGET, roots=[owner.did]).trust_key(owner).trust_key(lead)
    guard = Guard(rules.allow("look_up_customer", resource="job:*/*"), job_store=store)
    made = [
        lead.sign_call(
            "look_up_customer", parent_credential=card, customer_id=f"C{n}", post_quantum=True
        )
        for n in range(2)
    ]
    bad = copy.deepcopy(made[0])
    proof = bad["credential"]["proof"]
    if change == "stripped":
        bad["credential"]["proof"] = proof[0]
    elif change == "swapped":
        proof[1] = made[1]["credential"]["proof"][1]
    else:
        stranger = AgentIdentity(persist=False)
        stranger.signer._ensure_mldsa_keypair()
        proof[1] = data_integrity_hybrid.build_dual_proof(
            bad["credential"],
            ed25519_private_key=lead.signer._raw_priv,
            mldsa_secret_key=stranger.signer._mldsa_secret,
            ed25519_verification_method=lead.signer.verification_method_id(),
        )[1]
    decision = guard.check_call(bad)
    assert not decision.allowed, decision
    decision = guard.check_call(made[0])
    assert decision.allowed and decision.one_signature == () and decision.note is None


def test_two_signatures_are_not_eased_outside_a_pinned_owners_card():
    owner, lead, card, store = _job(names=False)
    for pin in (
        None,
        {"ed25519": _pin(owner)["ed25519"]},
        {**_pin(owner), "mldsa": _pin(lead)["mldsa"]},
    ):
        both = lead.sign_call(
            "look_up_customer", parent_credential=card, customer_id="C1", post_quantum=True
        )
        assert not _guard(owner, store, pin=pin).check_call(both).allowed
    root = AgentIdentity(persist=False)
    plain = root.sign(action="look_up_customer", target=TARGET, resource="customers/C1")
    guard = _guard(owner, store, roots=(root.did,))
    assert not guard.check(plain, Call("look_up_customer", "customers/C1")).allowed


def test_tools_and_grants_carry_both_proofs():
    owner, lead, card, store = _job()
    seen: List[Dict[str, Any]] = []

    def look_up_customer(customer_id: str) -> str:
        return customer_id

    def run(**how: Any) -> List[str]:
        # The card names the lead's key, so a guard asks for both.
        guard = _guard(owner, store) if how.get("post_quantum", True) else None
        signed_tool = signed(
            look_up_customer, target=TARGET, on_signed=seen.append, guard=guard, **how
        )
        assert signed_tool(customer_id=f"C{len(seen)}")
        return _suites(seen[-1])

    both = ["eddsa-jcs-2022", "mldsa44-jcs-2024"]
    assert run(signer=lead, parent_credential=card) == both
    assert run(signer=lead, parent_credential=card, post_quantum=False) == both[:1]
    helper = lead.helper(actions=["look_up_customer"], parent_credential=card)
    assert run(signer=lead) == both
    assert run(signer=helper) == both
    assert run(signer=helper, post_quantum=False) == both[:1]
    # What a grant carries does not depend on who hands it on.
    worker = AgentIdentity(persist=False)
    asked = dict(action="look_up_customer", target=TARGET, to=worker.did)
    job = card["credentialSubject"]["intent"]["resource"]
    for who in (lead, helper):
        chain = delegate(signer=who, resource=job, **asked)
        assert _suites(chain[-1]) == both
    assert _suites(delegate(signer=lead, resource=job, parent_credential=card, **asked)) == both
    made = worker.sign_call("look_up_customer", parent_credential=chain, customer_id="W")
    assert _guard(owner, store).check_call(made).allowed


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
    it, and the owner's proofs of the card fail too."""
    owner, lead, card, store = _job()
    stranger = AgentIdentity(persist=False)
    swapped = copy.deepcopy(card)
    job = swapped["credentialSubject"]["intent"]["policy"]["job"]
    job["mldsaPublicKey"] = _pin(stranger)["mldsa"]
    made = lead.sign_call("look_up_customer", parent_credential=card, customer_id="C1")
    decision = _guard(owner, store).check_call(_under(swapped, lead, made))
    assert not decision.allowed, decision
