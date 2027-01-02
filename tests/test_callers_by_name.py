"""A caller a policy names one by one is checked with a key this server got
for that caller, under a job card too. The names are the issuers, keys, roots
and rule blocks of the policy, the roles of a Hasura mapping and the SPIFFE
bindings a guard keeps. Everybody else works as before.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

import pytest

from vouch import AgentIdentity, Guard, grant_chain
from vouch.policy._names import callers_by_name
from vouch.job import MemoryJobStore
from vouch.job._rules import call_resource, issue_card
from vouch.policy import Policy

pytestmark = pytest.mark.post_quantum_default

TARGET = "acme"
PAY = {"action": "pay", "resource": "job:*/*"}
LOOK = {"action": "crm_lookup", "resource": "job:*/*"}


@pytest.fixture(autouse=True)
def _own_home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("VOUCH_DIR", str(tmp_path / ".vouch"))
    monkeypatch.delenv("VOUCH_GRANT", raising=False)
    monkeypatch.delenv("VOUCH_KEY", raising=False)


def new() -> AgentIdentity:
    return AgentIdentity(persist=False)


def pin(who: AgentIdentity, mldsa: bool = True) -> Dict[str, str]:
    out = {"ed25519": who.did[len("did:key:") :]}
    if mldsa:
        out["mldsa"] = who._signer.public_key_mldsa_multikey()
    return out


class CardJob:
    """An owner, a lead under the owner's job card, and a helper the lead
    gave a part to."""

    def __init__(self) -> None:
        self.owner, self.lead, self.helper = new(), new(), new()
        self.store = MemoryJobStore()
        lines = [{"action": "crm_lookup"}, {"action": "pay"}]
        self.card = issue_card(
            self.owner,
            self.lead,
            {"title": "t", "endsIn": 3600, "lines": lines},
            store_id=self.store.store_id,
            target=TARGET,
        )
        self.resource = self.card["credentialSubject"]["intent"]["resource"]

    def guard(
        self,
        rules: List[Dict[str, Any]],
        trust: Optional[Dict[str, Any]] = None,
        keys: Optional[Dict[str, Any]] = None,
        credential: Optional[Dict[str, Any]] = None,
        **options: Any,
    ) -> Guard:
        document = {
            "version": 1,
            "target": TARGET,
            "trust": {
                "roots": [self.owner.did],
                **(trust or {}),
                "keys": {self.owner.did: pin(self.owner), **(keys or {})},
            },
            "rules": rules,
        }
        if credential is not None:
            document["credential"] = credential
        return Guard(Policy.from_dict(document), job_store=self.store, audit=False, **options)

    def call(self, who: AgentIdentity, action: str = "pay", both: bool = True) -> Dict[str, Any]:
        """A call by ``who`` under the card, whose grants name the keys of
        each agent, with both signatures or with Ed25519 alone."""
        under: Any = self.card
        if who is not self.lead:
            given = self.lead.delegate(to=who, action=[action], parent_credential=self.card)
            under = grant_chain(self.card, given)
        arguments = {"to": "x"}
        credential = who._signer.sign(
            action=action,
            target=TARGET,
            resource=call_resource(self.resource.split(":", 1)[1].split("/")[0], arguments),
            parent_credential=under,
            post_quantum=both,
        )
        return {"action": action, "arguments": arguments, "credential": credential}


def everyone(*rules: Dict[str, Any]) -> Dict[str, Any]:
    return {"did": "*", "allow": list(rules)}


def test_a_helper_the_policy_names_needs_its_own_key_there():
    job = CardJob()
    rules = [everyone(LOOK), {"did": job.helper.did, "allow": [PAY]}]
    guard = job.guard(rules)
    decision = guard.check_call(job.call(job.helper))
    assert not decision.allowed
    assert decision.passport is None
    # The log says which key to pin, and the caller is told no more than that
    # its call did not verify.
    assert job.helper.did in str(decision.note)
    assert "trust.keys" in str(decision.note)
    assert job.helper.did not in decision.refusal_text("pay")
    # With its key pinned, its call carries both signatures and is taken.
    pinned = job.guard(rules, keys={job.helper.did: pin(job.helper)})
    assert not pinned.check_call(job.call(job.helper, both=False)).allowed
    assert pinned.check_call(job.call(job.helper)).allowed


def test_what_the_changelog_says_to_do_works():
    job = CardJob()
    given = job.lead.delegate(to=job.helper.did, action=["pay"], parent_credential=job.card)
    held = grant_chain(job.card, given)
    named = [everyone(LOOK, PAY), {"did": job.helper.did, "allow": [PAY]}]
    alone = job.helper.sign_call("pay", parent_credential=held, post_quantum=False, to="x")
    both = job.helper.sign_call("pay", parent_credential=held, post_quantum=True, to="x")
    pinned = job.guard(named, keys={job.helper.did: pin(job.helper)})
    assert not pinned.check_call(alone).allowed
    assert pinned.check_call(both).allowed
    # Or with no line of its own.
    helper = job.lead.helper(actions=["pay"], parent_credential=job.card)
    assert job.guard([everyone(LOOK, PAY)]).check_call(helper.sign_call("pay", to="x")).allowed


@pytest.mark.parametrize("where", ["issuers", "roots", "keys", "vitals"])
def test_every_part_of_the_policy_that_names_a_did_counts(where):
    job = CardJob()
    did = job.helper.did
    rules = [everyone(LOOK, PAY)]
    trust: Dict[str, Any] = {}
    keys: Dict[str, Any] = {}
    if where == "issuers":
        trust["issuers"] = [did]
    elif where == "roots":
        trust["roots"] = [job.owner.did, did]
    elif where == "keys":
        keys[did] = pin(job.helper, mldsa=False)
    assert job.guard(rules).check_call(job.call(job.helper)).allowed
    if where == "vitals":
        document = {"trust": {}, "heartbeat": {"vitals": [did]}}
        assert callers_by_name(document) == [did]
        return
    guard = job.guard(rules, trust=trust, keys=keys)
    assert not guard.check_call(job.call(job.helper)).allowed


def test_everybody_else_under_the_card_works_with_the_key_its_grant_names():
    job = CardJob()
    # The lead is the agent the owner gave the card to, so the owner's own
    # word stands for it, also in a block of its own.
    for rules in ([everyone(LOOK, PAY)], [{"did": job.lead.did, "allow": [LOOK, PAY]}]):
        assert job.guard(rules).check_call(job.call(job.lead)).allowed
    # A helper no part of the policy names, next to one that it does name.
    other = new()
    rules = [everyone(LOOK, PAY), {"did": other.did, "allow": [PAY]}]
    guard = job.guard(rules)
    assert guard.check_call(job.call(job.helper)).allowed
    assert guard.check_call(job.call(job.helper, "crm_lookup")).allowed
    assert not guard.check_call(job.call(other)).allowed


def test_a_policy_that_asks_for_ed25519_alone_is_as_it_was():
    job = CardJob()
    rules = [{"did": job.helper.did, "allow": [PAY]}]
    guard = job.guard(rules, credential={"requirePostQuantum": False})
    # The lead gives the part to the bare DID, so the grant names no key and
    # one signature is enough. A key that is named always needs its proof.
    plain = job.lead.delegate(to=job.helper.did, action=["pay"], parent_credential=job.card)
    held = grant_chain(job.card, plain)
    one = job.helper.sign_call("pay", parent_credential=held, post_quantum=False, to="x")
    assert guard.check_call(one).allowed
    assert not guard.check_call(job.call(job.helper, both=False)).allowed
    # A suite asked for by name asks for post-quantum too.
    document = guard.policy.to_dict()
    assert callers_by_name(document) == []
    document["credential"]["requireSuites"] = ["mldsa44-jcs-2024"]
    assert job.helper.did in callers_by_name(document)


def test_the_adapters_own_names_and_the_spiffe_bindings_count():
    from vouch.identity.spiffe import SpiffeBindings, issue_binding

    job = CardJob()
    rules = [everyone(LOOK, PAY)]
    guard = job.guard(rules)
    said = job.call(job.helper)
    assert not guard.check_call(said, callers_by_name=(job.helper.did,)).allowed
    assert guard.check_call(said, callers_by_name=(job.lead.did, new().did)).allowed

    binding = issue_binding(job.helper._signer, "spiffe://acme.com/payer")
    bound = job.guard(rules, spiffe=SpiffeBindings([binding]))
    decision = bound.check_call(job.call(job.helper), peer_spiffe_id="spiffe://acme.com/payer")
    assert not decision.allowed
    assert job.helper.did in str(decision.note)

    class Mine:
        """A check of your own names whom its ``spiffe_ids`` has an ID for."""

        def refusal(self, *args: Any, **kwargs: Any) -> None:
            return None

    class Names(Mine):
        def spiffe_ids(self, did: str) -> List[str]:
            return ["spiffe://a/b"] if did == job.helper.did else []

    peer = {"peer_spiffe_id": "spiffe://a/b"}
    # A check that cannot say whom it knows may know the helper.
    silent = job.guard(rules, spiffe=Mine()).check_call(job.call(job.helper), **peer)
    assert not silent.allowed
    assert "Add spiffe_ids(did) to the object" in str(silent.note)
    own = job.guard(rules, spiffe=Names())
    assert not own.check_call(job.call(job.helper), **peer).allowed
    assert own.check_call(job.call(job.lead), **peer).allowed


def test_under_a_card_a_suite_asked_for_by_name_needs_the_names():
    """With ``requireSuites`` asking for ML-DSA, a check that cannot say whom
    it knows may know the helper, whose key only the lead's grant names."""
    job = CardJob()

    class Mine:
        def refusal(self, *args: Any, **kwargs: Any) -> None:
            return None

    class Telling(Mine):
        def spiffe_ids(self, did: str) -> List[str]:
            return []

    named = {"requireSuites": ["eddsa-jcs-2022", "mldsa44-jcs-2024"]}
    asking = {**named, "requirePostQuantum": False}
    alone = {"requireSuites": ["eddsa-jcs-2022"], "requirePostQuantum": False}
    peer = {"peer_spiffe_id": "spiffe://a/b"}

    def asks(check: Any, credential: Any, said: Any = None, **keys: Any) -> Any:
        guard = job.guard([everyone(PAY)], credential=credential, spiffe=check, **keys)
        return guard.check_call(said or job.call(job.helper), **peer)

    for suites in (named, asking):
        refused = asks(Mine(), suites)
        assert not refused.allowed
        assert "Add spiffe_ids(did) to the object" in str(refused.note)
        assert asks(Mine(), suites, keys={job.helper.did: pin(job.helper)}).allowed
        assert asks(Telling(), suites).allowed
    # A policy that takes Ed25519 alone asks nothing of the check, when the
    # grant names no key either.
    plain = job.lead.delegate(to=job.helper.did, action=["pay"], parent_credential=job.card)
    held = grant_chain(job.card, plain)
    one = job.helper.sign_call("pay", parent_credential=held, post_quantum=False, to="x")
    assert asks(Mine(), alone, one).allowed


def test_the_verifier_reads_its_own_trusted_keys_as_names():
    """Outside a guard too: a DID the verifier was told of by name, found
    further down a chain, needs a key the verifier got for it."""
    from vouch._corecall import call
    from vouch.crypto import multikey

    owner, lead, named = new(), new(), new()
    keys = {who.did: who._signer.public_key_mldsa_multikey() for who in (owner, lead, named)}
    first = owner.delegate(to=lead.did, action="read", target=TARGET, resource="docs")
    second = lead.delegate(
        to=named.did, action="read", target=TARGET, resource="docs", parent_credential=first
    )
    credential = named._signer.sign(
        action="read", target=TARGET, resource="docs", parent_credential=grant_chain(first, second)
    )
    request = {
        "credential": credential,
        "now": credential["validFrom"],
        "trustedRoot": [owner.did],
        "mldsaKeys": keys,
        "callersByName": [named.did],
        "checkStatus": False,
    }
    assert multikey.decode(keys[named.did])[0] == "ML-DSA-44"
    assert call("verify_decision", request)["valid"] is True
    # The verifier has the key of each of them itself: no name matters.
    assert call("verify_decision", {**request, "callersByName": []})["valid"] is True
    del request["callersByName"]
    assert call("verify_decision", request)["valid"] is True
    with pytest.raises(Exception, match="callersByName"):
        call("verify_decision", dict(request, callersByName=[1]))
