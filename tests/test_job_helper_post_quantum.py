"""``helper(...)`` and ``sign_call(...)`` take ``post_quantum`` as ``sign``
and ``delegate`` do: both proofs by default, Ed25519 alone with False, and
anything else refused before a key is used.

A swarm's helpers are made at run time, so no guard can pin their ML-DSA
keys. The working setup: the owner's card carries both proofs and the guard
checks them under the owner's pinned keys, while the agents sign their own
grants and calls with Ed25519 alone and the guard opts out for those.
"""

from __future__ import annotations

import copy
from typing import Any, Dict, List, Tuple

import pytest

from vouch import AgentIdentity, Guard
from vouch.crypto import data_integrity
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


def _guard(owner: AgentIdentity, store: MemoryJobStore, **credential: Any) -> Guard:
    rules = Rules(target=TARGET, roots=[owner.did], **credential).trust_key(owner)
    return Guard(rules.allow("look_up_customer", resource="job:*/*"), job_store=store)


#: The swarm setup: the owner's proofs under its pin, the agents' calls Ed25519 alone.
SWARM = {"credential": {"requirePostQuantum": False, "requirePostQuantumJobCards": True}}


def test_helper_and_sign_call_sign_both_proofs_by_default():
    _, lead, card, _ = _job()
    helper = lead.helper(actions=["look_up_customer"], parent_credential=card)
    assert _suites(helper._held[-1]) == ["eddsa-jcs-2022", "mldsa44-jcs-2024"]
    call = helper.sign_call("look_up_customer", customer_id="C1")
    assert _suites(call["credential"]) == ["eddsa-jcs-2022", "mldsa44-jcs-2024"]
    assert call["arguments"] == {"customer_id": "C1"}


def test_post_quantum_false_signs_the_grant_and_the_call_with_ed25519_alone():
    _, lead, card, _ = _job()
    helper = lead.helper(actions=["look_up_customer"], parent_credential=card, post_quantum=False)
    assert _suites(helper._held[-1]) == ["eddsa-jcs-2022"]
    # The card above it keeps the owner's two proofs.
    assert _suites(helper._held[0]) == ["eddsa-jcs-2022", "mldsa44-jcs-2024"]
    call = helper.sign_call("look_up_customer", customer_id="C1", post_quantum=False)
    assert _suites(call["credential"]) == ["eddsa-jcs-2022"]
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


def test_a_swarm_works_with_the_owner_pinned_and_the_agents_on_ed25519():
    owner, lead, card, store = _job()
    guard = _guard(owner, store, **SWARM)
    helper = lead.helper(actions=["look_up_customer"], parent_credential=card, post_quantum=False)
    grand = helper.helper(actions=["look_up_customer"], post_quantum=False)
    for n, who in enumerate((lead, helper, grand)):
        made = who.sign_call("look_up_customer", customer_id=f"C{n}", post_quantum=False)
        decision = guard.check_call(made)
        assert decision.allowed, decision
        # Said plainly, in the decision and in the log line.
        assert decision.note == "the call under the job card is signed with Ed25519 alone"


def test_an_unpinned_agent_that_signs_both_proofs_is_refused_even_under_the_opt_out():
    """Its ML-DSA key is not known, so its second proof cannot be checked."""
    owner, lead, card, store = _job()
    guard = _guard(owner, store, **SWARM)
    helper = lead.helper(actions=["look_up_customer"], parent_credential=card)
    assert not guard.check_call(helper.sign_call("look_up_customer", customer_id="C1")).allowed
    both = lead.sign_call("look_up_customer", customer_id="C2")
    assert not guard.check_call(both).allowed


def test_the_default_guard_refuses_an_ed25519_alone_call():
    owner, lead, card, store = _job()
    guard = _guard(owner, store)
    made = lead.sign_call(
        "look_up_customer", parent_credential=card, customer_id="C1", post_quantum=False
    )
    assert not guard.check_call(made).allowed


def test_a_card_whose_ml_dsa_proof_was_taken_off_is_refused_by_the_swarm_guard():
    owner, lead, card, store = _job()
    guard = _guard(owner, store, **SWARM)
    bare = dict(card)
    bare["proof"] = card["proof"][0]
    # An honest lead will not sign under it; a call made by hand still fails.
    with pytest.raises(ValueError):
        lead.sign_call(
            "look_up_customer", parent_credential=bare, customer_id="C1", post_quantum=False
        )
    made = lead.sign_call(
        "look_up_customer", parent_credential=card, customer_id="C1", post_quantum=False
    )
    assert guard.check_call(copy.deepcopy(made)).allowed
    # The same call again, under the bare card, signed again by hand.
    again = lead.sign_call(
        "look_up_customer", parent_credential=card, customer_id="C2", post_quantum=False
    )
    forged = copy.deepcopy(again["credential"])
    forged.pop("proof")
    forged["credentialSubject"]["delegationChain"][0]["parentCredential"] = bare
    signer = lead._signer
    forged["proof"] = data_integrity.build_proof(
        forged, signer._credential_signer(), signer.verification_method_id()
    )
    decision = guard.check_call({**again, "credential": forged})
    assert not decision.allowed, decision


def test_the_log_line_says_a_job_call_is_ed25519_alone(caplog):
    owner, lead, card, store = _job()
    guard = _guard(owner, store, **SWARM)
    made = lead.sign_call(
        "look_up_customer", customer_id="C9", parent_credential=card, post_quantum=False
    )
    with caplog.at_level("INFO", logger="vouch.guard"):
        assert guard.check_call(made).allowed
    allowed = [r.getMessage() for r in caplog.records if r.getMessage().startswith("ALLOW")]
    assert allowed and "[the call under the job card is signed with Ed25519 alone]" in allowed[0]
