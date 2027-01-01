"""Job cards with two signatures: an owner whose key has an ML-DSA part
signs the card, the yes and the stop with an Ed25519 proof and then an
ML-DSA proof. The guard checks both; a card, yes or stop whose ML-DSA-44
proof was stripped, made with another key, taken from another card or
forged counts for nothing. An owner with Ed25519 alone works as before.
"""

from __future__ import annotations

import base64
import copy
from typing import Any, Dict, Optional

import pytest

from vouch import AgentIdentity, Guard, Signer
from vouch.crypto import data_integrity
from vouch.guard import Refused, require
from vouch.job import MemoryJobStore, approve_request, sign_approval, sign_stop
from vouch.job._rules import call_resource, issue_card, rule
from vouch.keys import generate_identity
from vouch.policy import Rules

TARGET = "acme-dev"
BODY: Dict[str, Any] = {
    "title": "Look up customers and deploy once",
    "endsIn": 3600,
    "lines": [
        {"action": "crm_lookup", "different": "customer_id", "max": 20},
        {"action": "deploy", "ask": True},
    ],
}


@pytest.fixture(autouse=True)
def _own_home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("VOUCH_DIR", str(tmp_path / ".vouch"))
    monkeypatch.delenv("VOUCH_GRANT", raising=False)
    monkeypatch.delenv("VOUCH_KEY", raising=False)


def owner_with_mldsa() -> AgentIdentity:
    """An owner whose key has an ML-DSA part. The tests here run with the
    Ed25519-alone defaults (tests/_classical.py), so the lead signs its own
    calls with Ed25519 alone, and the owner is given its ML-DSA key here."""
    return AgentIdentity.from_keypair(generate_identity(post_quantum=True))


def owner_with_mldsa65() -> AgentIdentity:
    """An owner whose post-quantum key is ML-DSA-65."""
    keys = generate_identity(post_quantum=True, post_quantum_suite="mldsa65-jcs-2024")
    return AgentIdentity.from_keypair(keys)


def suites(doc: Dict[str, Any]) -> Any:
    proof = doc["proof"]
    if isinstance(proof, dict):
        return proof["cryptosuite"]
    return [p["cryptosuite"] for p in proof]


def stripped(doc: Dict[str, Any]) -> Dict[str, Any]:
    out = copy.deepcopy(doc)
    out["proof"] = doc["proof"][0]
    return out


def forged(doc: Dict[str, Any]) -> Dict[str, Any]:
    out = copy.deepcopy(doc)
    value = base64.urlsafe_b64encode(bytes([0x42]) * 2420).decode().rstrip("=")
    out["proof"][1]["proofValue"] = "u" + value
    return out


def mldsa_of(doc: Dict[str, Any], other: Dict[str, Any]) -> Dict[str, Any]:
    out = copy.deepcopy(doc)
    out["proof"][1] = copy.deepcopy(other["proof"][1])
    return out


class Job:
    """An owner, a lead, a card, a store and a guard with two tools."""

    def __init__(
        self,
        owner: Any = None,
        keys: Optional[Dict[str, Any]] = None,
        credential: Optional[Dict[str, Any]] = None,
    ) -> None:
        self.owner = owner if owner is not None else owner_with_mldsa()
        self.lead = AgentIdentity(persist=False)
        self.store = MemoryJobStore()
        self.card = issue_card(
            self.owner, self.lead.did, BODY, store_id=self.store.store_id, target=TARGET
        )
        self.card_id = self.card["credentialSubject"]["intent"]["resource"].split(":", 1)[1]
        did = self.card["issuer"]
        trust: Dict[str, Any] = {"roots": [did]}
        if keys is not None:
            trust["keys"] = {did: keys}
        sections: Dict[str, Any] = {} if credential is None else {"credential": credential}
        rules = (
            Rules(target=TARGET, trust=trust, **sections)
            .allow("crm_lookup", resource="job:*/*")
            .allow("deploy", resource="job:*/*")
        )
        self.guard = Guard(rules, job_store=self.store)
        self.ran = []
        ran = self.ran

        @require(self.guard)
        def crm_lookup(customer_id: str) -> str:
            ran.append(customer_id)
            return customer_id

        @require(self.guard)
        def deploy(env: str) -> str:
            ran.append(env)
            return env

        self.tools = {"crm_lookup": crm_lookup, "deploy": deploy}

    def sign(self, action: str, card: Optional[Dict[str, Any]] = None, **arguments: Any) -> Any:
        """The lead's call under ``card`` (the job's own by default). An honest
        signer will not sign under a card whose proofs do not fit, so a call
        under such a card is made by hand: the call under the whole card,
        with the card in its chain swapped, signed again."""
        whole = self.lead.sign(
            action=action,
            target=TARGET,
            resource=call_resource(self.card_id, arguments),
            parent_credential=self.card,
        )
        if card is None:
            return whole
        made = copy.deepcopy(whole)
        made.pop("proof")
        made["credentialSubject"]["delegationChain"][0]["parentCredential"] = card
        signer = self.lead._signer
        made["proof"] = data_integrity.build_proof(
            made, signer._credential_signer(), signer.verification_method_id()
        )
        return made

    def call(self, action: str, card: Optional[Dict[str, Any]] = None, **arguments: Any) -> Any:
        return self.tools[action](credential=self.sign(action, card, **arguments), **arguments)

    def refused(self, action: str, card: Optional[Dict[str, Any]] = None, **arguments: Any) -> Any:
        with pytest.raises(Refused) as caught:
            self.call(action, card, **arguments)
        return caught.value.decision


def pins(owner: AgentIdentity, mldsa: Optional[str] = None) -> Dict[str, Any]:
    signer = owner._signer
    return {
        "ed25519": signer.get_public_key_multikey(),
        "mldsa": mldsa or signer.public_key_mldsa_multikey(),
    }


def test_the_card_the_yes_and_the_stop_carry_both_proofs():
    job = Job()
    assert suites(job.card) == ["eddsa-jcs-2022", "mldsa44-jcs-2024"]
    named = job.card["credentialSubject"]["intent"]["policy"]["job"]["mldsaPublicKey"]
    assert named == job.owner._signer.public_key_mldsa_multikey()
    assert job.call("crm_lookup", customer_id="C1") == "C1"
    assert job.refused("deploy", env="prod").code == "job_ask"
    yes = approve_request(job.owner, job.store, 1, job.card)
    assert suites(yes) == ["eddsa-jcs-2022", "mldsa44-jcs-2024"]
    assert job.call("deploy", env="prod") == "prod"
    assert job.refused("deploy", env="prod").code == "job_ask"
    stop = sign_stop(job.owner, job.card)
    assert suites(stop) == ["eddsa-jcs-2022", "mldsa44-jcs-2024"]
    job.store.stop(stop, job.card)
    assert job.refused("crm_lookup", customer_id="C2").code == "job_stopped"
    assert job.ran == ["C1", "prod"]


def test_a_card_that_lost_or_changed_its_mldsa44_proof_is_refused():
    job = Job()
    other = Job(owner=job.owner)  # another card of the same owner
    for card in (stripped(job.card), forged(job.card), mldsa_of(job.card, other.card)):
        decision = job.refused("crm_lookup", card, customer_id="C1")
        assert not decision.allowed
    assert job.ran == []
    # The core's own check says why.
    for card in (stripped(job.card), forged(job.card), mldsa_of(job.card, other.card)):
        checked = rule(
            "job.check",
            credential=job.sign("crm_lookup", customer_id="C1"),
            chain=[card],
            call={
                "action": "crm_lookup",
                "target": TARGET,
                "resource": call_resource(job.card_id, {"customer_id": "C1"}),
                "arguments": {"customer_id": "C1"},
            },
            storeId=job.store.store_id,
        )
        assert checked["refusal"]["code"] == "job_no_card"


def test_a_yes_or_stop_without_a_good_mldsa44_proof_counts_for_nothing():
    job = Job()
    other = Job(owner=job.owner)
    assert job.refused("deploy", env="prod").code == "job_ask"
    request = job.store.read()["requests"][0]
    good = sign_approval(job.owner, job.card, request)
    for bad in (stripped(good), forged(good)):
        with pytest.raises(ValueError):
            job.store.approve(1, bad, job.card)
    # A yes with both proofs for another card is no yes for this one.
    assert other.refused("deploy", env="prod").code == "job_ask"
    for_other = sign_approval(job.owner, other.card, other.store.read()["requests"][0])
    with pytest.raises(ValueError):
        job.store.approve(1, for_other, job.card)
    with pytest.raises(ValueError):
        job.store.approve(1, mldsa_of(good, for_other), job.card)
    assert job.refused("deploy", env="prod").code == "job_ask"
    stop = sign_stop(job.owner, job.card)
    for bad in (stripped(stop), forged(stop), sign_stop(job.owner, other.card)):
        with pytest.raises(ValueError):
            job.store.stop(bad, job.card)
    assert job.call("crm_lookup", customer_id="C1") == "C1"


def test_a_pinned_mldsa44_key_must_be_the_one_the_card_was_signed_with():
    owner = owner_with_mldsa()
    job = Job(owner=owner, keys=pins(owner))
    assert job.call("crm_lookup", customer_id="C1") == "C1"
    stranger = owner_with_mldsa()
    wrong = Job(owner=owner, keys=pins(owner, stranger._signer.public_key_mldsa_multikey()))
    assert not wrong.refused("crm_lookup", customer_id="C1").allowed


def test_require_post_quantum_job_cards_asks_the_owners_pin_and_not_the_agents():
    owner = owner_with_mldsa()
    switch = {"requirePostQuantumJobCards": True}
    job = Job(owner=owner, keys=pins(owner), credential=switch)
    # The lead's own call carries the Ed25519 proof alone, and passes.
    assert suites(job.sign("crm_lookup", customer_id="C1")) == "eddsa-jcs-2022"
    assert job.call("crm_lookup", customer_id="C1") == "C1"
    # A yes from the pinned owner counts.
    assert job.refused("deploy", env="prod").code == "job_ask"
    approve_request(owner, job.store, 1, job.card)
    assert job.call("deploy", env="prod") == "prod"
    # No pin, or a pin with Ed25519 alone: the card is refused.
    for keys in (None, {"ed25519": owner._signer.get_public_key_multikey()}):
        unpinned = Job(owner=owner, keys=keys, credential=switch)
        decision = unpinned.refused("crm_lookup", customer_id="C1")
        assert not decision.allowed
        assert decision.code == "job_no_card"
        assert unpinned.ran == []
    # Off, the same unpinned card is used as before.
    assert Job(owner=owner).call("crm_lookup", customer_id="C1") == "C1"


def test_an_owner_with_an_mldsa65_key_signs_the_card_the_yes_and_the_stop():
    owner = owner_with_mldsa65()
    switch = {"requirePostQuantumJobCards": True}
    job = Job(owner=owner, keys=pins(owner), credential=switch)
    both = ["eddsa-jcs-2022", "mldsa65-jcs-2024"]
    assert suites(job.card) == both
    assert job.call("crm_lookup", customer_id="C1") == "C1"
    assert job.refused("deploy", env="prod").code == "job_ask"
    yes = approve_request(owner, job.store, 1, job.card)
    assert suites(yes) == both
    assert job.call("deploy", env="prod") == "prod"
    stop = sign_stop(owner, job.card)
    assert suites(stop) == both
    job.store.stop(stop, job.card)
    assert job.refused("crm_lookup", customer_id="C2").code == "job_stopped"
    assert job.ran == ["C1", "prod"]


def test_a_card_that_names_an_mldsa65_key_takes_no_other_proof():
    owner = owner_with_mldsa65()
    job = Job(owner=owner)
    other = Job(owner=owner)
    relabelled = copy.deepcopy(job.card)
    relabelled["proof"][1]["cryptosuite"] = "mldsa44-jcs-2024"
    # The same Ed25519 key with an ML-DSA-44 key: a proof of another level.
    lower = owner_with_mldsa()
    unsigned = {k: v for k, v in job.card.items() if k != "proof"}
    wrong_level = copy.deepcopy(job.card)
    wrong_level["proof"][1] = lower._signer.attach_proof_set(unsigned)["proof"][1]
    for card in (
        stripped(job.card),
        forged(job.card),
        mldsa_of(job.card, other.card),
        relabelled,
        wrong_level,
    ):
        assert not job.refused("crm_lookup", card, customer_id="C1").allowed
    assert job.ran == []
    assert job.refused("deploy", env="prod").code == "job_ask"
    good = sign_approval(owner, job.card, job.store.read()["requests"][0])
    stop = sign_stop(owner, job.card)
    for bad in (stripped(good), forged(good)):
        with pytest.raises(ValueError):
            job.store.approve(1, bad, job.card)
    for bad in (stripped(stop), forged(stop)):
        with pytest.raises(ValueError):
            job.store.stop(bad, job.card)


def test_an_owner_with_ed25519_alone_signs_once_as_before():
    keys = generate_identity()
    owner = Signer.from_keypair(keys)
    job = Job(owner=owner)
    assert suites(job.card) == "eddsa-jcs-2022"
    assert "mldsaPublicKey" not in job.card["credentialSubject"]["intent"]["policy"]["job"]
    assert job.refused("deploy", env="prod").code == "job_ask"
    yes = approve_request(owner, job.store, 1, job.card)
    assert suites(yes) == "eddsa-jcs-2022"
    assert job.call("deploy", env="prod") == "prod"
    stop = sign_stop(owner, job.card)
    assert suites(stop) == "eddsa-jcs-2022"
    job.store.stop(stop, job.card)
    assert job.refused("crm_lookup", customer_id="C1").code == "job_stopped"
