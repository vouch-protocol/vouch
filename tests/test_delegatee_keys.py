"""Grants that name the post-quantum keys of the agent they are for.

A server pins the keys of the root alone. Each grant then says which keys the
next signer holds, and counts only when it was checked with a post-quantum key
known before it was read.
"""

from __future__ import annotations

import copy
import json
import logging
from typing import Any, Dict

import pytest

import vouch
from tests._delegatee_keys import (
    EVERYTHING,
    FIELD,
    TARGET,
    Party,
    call,
    grant,
    guard_of,
    policy_of,
)
from vouch import AgentIdentity, Guard
from vouch.guard._engine import Call

pytestmark = pytest.mark.post_quantum_default

READ = Call(action="read", resource="docs/q3")


@pytest.fixture(autouse=True)
def _own_home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("VOUCH_DIR", str(tmp_path / ".vouch"))
    monkeypatch.delenv("VOUCH_GRANT", raising=False)
    monkeypatch.delenv("VOUCH_KEY", raising=False)


@pytest.fixture
def people():
    return [Party() for _ in range(4)]


def allowed(guard: Guard, credential: Dict[str, Any], what: Call = READ) -> bool:
    return guard.check(credential, what).allowed


# --- what works with the root's keys alone -------------------------------------------


def test_one_two_and_three_grants_deep_with_the_root_alone_pinned(people):
    owner, lead, helper, last = people
    guard = guard_of([owner])
    first = grant(owner, lead)
    second = grant(lead, helper, first)
    third = grant(helper, last, second)
    for who, held, by in ((lead, first, owner), (helper, second, lead), (last, third, helper)):
        decision = guard.check(call(who, held), READ)
        assert decision.allowed, decision
        assert decision.passport.key_named_by == by.did


def test_the_ordinary_calls_name_the_keys_and_carry_both_signatures():
    owner, lead, helper = (AgentIdentity(persist=False) for _ in range(3))
    first = owner.delegate(to=lead.agent_line, action="read", target=TARGET, resource="docs")
    second = lead.delegate(
        to=helper, action="read", target=TARGET, resource="docs", parent_credential=first
    )
    assert set(first["credentialSubject"]["intent"][FIELD]) == {"mldsa"}
    said = helper._signer.sign(
        action="read",
        target=TARGET,
        resource="docs/q3",
        parent_credential=vouch.grant_chain(first, second),
    )
    links = said["credentialSubject"]["delegationChain"]
    # The keys are in the grants alone. A link's copy of an intent has none.
    assert all(FIELD not in link["intent"] for link in links)
    assert all(FIELD in link["parentCredential"]["credentialSubject"]["intent"] for link in links)
    root = Party.__new__(Party)
    root.did, root.agent = owner.did, owner
    pins = {
        owner.did: {
            "ed25519": owner.did[len("did:key:") :],
            "mldsa": owner._signer.public_key_mldsa_multikey(),
        }
    }
    assert allowed(guard_of([root], pins), said)


@pytest.mark.parametrize("level, slhdsa128", [(65, False), (44, True), (65, True)])
def test_the_bigger_key_and_the_second_one_work_the_same_way(level, slhdsa128):
    owner, agent, helper = Party(65), Party(level, slhdsa128), Party()
    guard = guard_of([owner])
    held = grant(owner, agent)
    assert allowed(guard, call(agent, held))
    assert allowed(guard, call(helper, grant(agent, helper, held)))


def test_a_grant_without_the_field_is_what_it_was(people):
    owner, agent, *_ = people
    held = grant(owner, agent, names=False)
    assert FIELD not in json.dumps(held)
    decision = guard_of([owner]).check(call(agent, held), READ)
    assert not decision.allowed
    pinned = guard_of([owner], {p.did: p.pin() for p in (owner, agent)})
    good = pinned.check(call(agent, held), READ)
    assert good.allowed and good.passport.key_named_by is None


def test_the_log_says_what_to_do_about_a_grant_that_names_no_key(people, caplog):
    owner, agent, *_ = people
    guard = guard_of([owner])
    with caplog.at_level(logging.INFO, logger="vouch.guard"):
        decision = guard.check(call(agent, grant(owner, agent, names=False)), READ)
    assert not decision.allowed
    line = caplog.text
    assert agent.did in line
    assert "vouch whoami --keys" in line and "vouch delegate --to agent.txt" in line
    # The caller is told no more than before.
    assert agent.did not in decision.refusal_text("read")


def test_the_allowed_line_and_the_audit_entry_say_who_named_the_key(people, tmp_path, caplog):
    owner, agent, *_ = people
    trail = tmp_path / "trail"
    guard = guard_of([owner], audit=str(trail))
    with caplog.at_level(logging.INFO, logger="vouch.guard"):
        assert allowed(guard, call(agent, grant(owner, agent)))
    assert f"[key named by {owner.did}]" in caplog.text
    written = trail.read_text()
    assert f'"keyNamedBy":"{owner.did}"' in written.replace(" ", "")


# --- somebody who can write another agent's Ed25519 signature --------------------------


def test_a_copy_of_the_agent_with_another_ml_dsa_key_gets_nowhere(people):
    owner, agent, *_ = people
    guard, fake = guard_of([owner]), agent.forged()
    held = grant(owner, agent)
    assert not allowed(guard, call(fake, held))
    assert not allowed(guard, call(fake, held, both=False))
    # The key inside the grant changed, or a whole new grant in the owner's name.
    changed = copy.deepcopy(held)
    changed["credentialSubject"]["intent"][FIELD] = fake.keys
    assert not allowed(guard, call(fake, changed))
    assert not allowed(guard, call(fake, grant(owner.forged(), fake)))
    assert not allowed(guard, call(fake, grant(owner, agent, names=False)))
    assert allowed(guard, call(agent, held))


def test_a_line_changed_on_the_way_helps_nobody_who_changed_it(people):
    owner, agent, other, _ = people
    guard = guard_of([owner])
    # Another key in the line: the agent's own calls are refused, and so are
    # those of whoever holds the key, who has no Ed25519 key of the agent.
    held = grant(owner, agent, names=other.keys)
    assert not allowed(guard, call(agent, held))
    assert not allowed(guard, call(other, held))
    # Another DID in the line: the grant is for that one and no use to the agent.
    held = grant(owner, other)
    assert not allowed(guard, call(agent, held))


def test_a_grant_on_ed25519_alone_names_nothing(people):
    """The field counts only from a grant whose post-quantum proof held."""
    owner, agent, helper, _ = people
    alone = grant(owner, agent, both=False)
    assert not allowed(guard_of([owner]), call(agent, alone))
    # The same where the policy takes Ed25519 alone and has no pin for the
    # owner: the call passes on Ed25519, and nobody named a key.
    bare = {owner.did: owner.pin(mldsa=False)}
    lax = guard_of([owner], bare, credential={"requirePostQuantum": False})
    decision = lax.check(call(agent, alone, both=False), READ)
    assert decision.allowed and decision.passport.key_named_by is None
    # Named or not, a wrong key in such a grant is not taken as the agent's.
    wrong = grant(owner, agent, names=helper.keys, both=False)
    decision = lax.check(call(agent, wrong, both=False), READ)
    assert decision.allowed and decision.passport.key_named_by is None


def test_a_named_key_is_a_duty_also_where_ed25519_alone_would_do(people):
    owner, agent, *_ = people
    guard = guard_of([owner], credential={"requirePostQuantum": False})
    assert not allowed(guard, call(agent, grant(owner, agent), both=False))
    assert allowed(guard, call(agent, grant(owner, agent)))
    assert allowed(guard, call(agent, grant(owner, agent, names=False), both=False))


def test_a_pin_and_a_named_key_that_differ_refuse_the_call(people):
    owner, agent, other, _ = people
    pins = {p.did: p.pin() for p in (owner, agent)}
    held = grant(owner, agent, names=other.keys)
    decision = guard_of([owner], pins).check(call(agent, held), READ)
    assert not decision.allowed
    assert decision.code == "link_signature_invalid"
    assert allowed(guard_of([owner], pins), call(agent, grant(owner, agent)))


def test_a_key_counts_in_its_own_chain_alone(people):
    owner, agent, *_ = people
    guard = guard_of([owner])
    assert allowed(guard, call(agent, grant(owner, agent)))
    assert not allowed(guard, call(agent, grant(owner, agent, names=False)))


def test_the_copy_of_an_intent_in_a_link_names_nothing(people):
    """The next intent is repeated in the link above it. Only the grant
    itself, which its issuer signed, says which keys are the agent's."""
    owner, agent, *_ = people
    guard = guard_of([owner])
    said = call(agent, grant(owner, agent, names=False))
    link = said["credentialSubject"]["delegationChain"][0]
    link["intent"][FIELD] = agent.keys
    link[FIELD] = agent.keys
    assert not allowed(guard, agent.seal(said))


@pytest.mark.parametrize(
    "wrong",
    [
        {},
        {"mldsa": None},
        {"ed25519": "z6Mk"},
        [],
        "u",
        "extra",
        "cut",
        "old-form",
        "list",
        "swapped",
    ],
)
def test_a_malformed_field_refuses_the_chain(people, wrong):
    owner, agent, *_ = people
    good = agent.keys["mldsa"]
    value = {
        "extra": {"mldsa": good, "other": good},
        "cut": {"mldsa": good[:-8]},
        "old-form": {"mldsa": "z" + good[1:]},
        "list": {"mldsa": [good, good]},
        "swapped": {"slhdsa128": good},
    }.get(wrong if isinstance(wrong, str) else "", wrong)
    held = grant(owner, agent)
    held["credentialSubject"]["intent"][FIELD] = value
    held = owner.seal(held)
    said = call(agent, grant(owner, agent, names=False))
    said["credentialSubject"]["delegationChain"][0]["parentCredential"] = held
    outcome = vouch.verify(
        agent.seal(said),
        trusted_root=owner.did,
        mldsa_key_resolver={owner.did: owner.keys["mldsa"]}.get,
        replay_store=False,
    )
    assert not outcome.valid
    assert outcome.reason in ("malformed_delegation", "delegation_link_signature_invalid")


def test_a_did_web_agent_takes_no_keys_from_a_grant(people):
    owner, *_ = people
    with pytest.raises(ValueError, match="did:key"):
        owner.agent.signer.sign(
            intent={
                "action": "read",
                "target": TARGET,
                "resource": "docs",
                "delegatee": "did:web:agents.example.com",
                FIELD: owner.keys,
            }
        )


# --- a borrowed name ------------------------------------------------------------------


def borrowed(people):
    """The owner's grant to a lead, and the lead's grant to somebody else's
    name with a key of the lead's own."""
    owner, lead, victim, _ = people
    fake = victim.forged()
    first = grant(owner, lead)
    return owner, lead, victim, fake, first, grant(lead, fake, first)


def test_a_caller_with_rules_of_its_own_needs_a_key_of_its_own(people):
    owner, lead, victim, fake, first, chain = borrowed(people)
    rules = [EVERYTHING, {"did": victim.did, "allow": [{"action": "read", "resource": "docs/**"}]}]
    guard = guard_of([owner], rules=rules)
    assert not allowed(guard, call(fake, chain))
    # The owner's own word for that caller is enough, with no pin.
    assert allowed(guard, call(victim, grant(owner, victim)))
    # And so is a pin, further down a chain.
    pinned = guard_of([owner], {p.did: p.pin() for p in (owner, victim)}, rules)
    assert not allowed(pinned, call(fake, chain))
    assert allowed(pinned, call(victim, grant(lead, victim, first)))


def test_a_second_root_further_down_is_not_the_root_of_this_chain(people):
    owner, lead, victim, other_root = people
    rules = [EVERYTHING, {"did": victim.did, "allow": [{"action": "read", "resource": "docs/**"}]}]
    guard = guard_of([owner, other_root], rules=rules)
    fake_root, fake = other_root.forged(), victim.forged()
    first = grant(owner, lead)
    second = grant(lead, fake_root, first)
    assert not allowed(guard, call(fake_root, second))
    assert not allowed(guard, call(fake, grant(fake_root, fake, second)))


def test_a_name_the_policy_knows_in_the_middle_of_a_chain_needs_its_own_key(people):
    """What a named signer passes on is no better than what it may do."""
    owner, lead, victim, last = people
    rules = [EVERYTHING, {"did": victim.did, "allow": [{"action": "read", "resource": "docs/**"}]}]
    first = grant(owner, lead)
    chain = grant(victim, last, grant(lead, victim, first))
    assert not allowed(guard_of([owner], rules=rules), call(last, chain))
    pins = {p.did: p.pin() for p in (owner, victim)}
    assert allowed(guard_of([owner], pins, rules), call(last, chain))
    # The first agent of the chain has the owner's own word.
    rules[1]["did"] = lead.did
    assert allowed(guard_of([owner], rules=rules), call(last, chain))


def test_a_pin_of_the_ed25519_key_alone_is_a_name_too(people):
    owner, lead, victim, fake, first, chain = borrowed(people)
    pins = {owner.did: owner.pin(), victim.did: victim.pin(mldsa=False)}
    assert not allowed(guard_of([owner], pins), call(fake, chain))


def test_a_hasura_role_for_one_did_is_for_that_agent_alone(people):
    from vouch.guard.hasura import ACTION, HasuraWebhook, RoleMapping

    owner, lead, admin, _ = people
    fake, url = admin.forged(), "https://api.example.com/v1/graphql"
    hook = HasuraWebhook(
        guard_of([owner]), resource=url, roles=RoleMapping(did_roles={admin.did: "admin"})
    )

    def asked(who, held):
        said = call(who, held, resource=url, action=ACTION)
        return hook.authenticate({"Vouch-Credential": json.dumps(said)})

    first = grant(owner, lead, resource=url, action=ACTION)
    ok, session = asked(lead, first)
    assert ok and session["X-Hasura-Role"] != "admin"
    assert session["X-Hasura-Vouch-Key-Named-By"] == owner.did
    ok, session = asked(fake, grant(lead, fake, first, resource=url, action=ACTION))
    assert not ok and "X-Hasura-Role" not in session
    ok, session = asked(admin, grant(owner, admin, resource=url, action=ACTION))
    assert ok and session["X-Hasura-Role"] == "admin"


def test_a_workspace_binding_is_for_the_agent_it_was_made_by(people):
    from vouch.identity.spiffe import SpiffeBindings, issue_binding

    owner, lead, bound, fake, first, chain = borrowed(people)
    kept = issue_binding(bound.agent.signer, "spiffe://example.com/payer")
    other = issue_binding(bound.agent.signer, "spiffe://example.com/lead")
    sent = fake.seal(other)
    for presented in (False, True):
        guard = guard_of([owner], spiffe=SpiffeBindings([kept], accept_presented=presented))
        what = Call(
            action="read",
            resource="docs/q3",
            peer_spiffe_id="spiffe://example.com/lead",
            spiffe_binding=sent,
        )
        assert not allowed(guard, call(fake, chain), what)
    own = Call(action="read", resource="docs/q3", peer_spiffe_id="spiffe://example.com/payer")
    guard = guard_of([owner], spiffe=SpiffeBindings([kept]))
    assert allowed(guard, call(bound, grant(owner, bound)), own)


def test_a_workspace_check_that_cannot_say_whom_it_knows(people, caplog):
    owner, lead, bound, last = people[:4]
    borrowed = bound.forged()
    first = grant(owner, lead)

    class Mine:
        """Takes one workspace for ``bound``, and has no ``spiffe_ids``."""

        def refusal(self, did: str, peer: Any, **_more: Any) -> Any:
            return None if (did, peer) == (bound.did, "spiffe://a/b") else "another workspace"

    class Telling(Mine):
        def spiffe_ids(self, did: str) -> Any:
            return ["spiffe://a/b"] if did == bound.did else []

    known = Call(action="read", resource="docs/q3", peer_spiffe_id="spiffe://a/b")
    lent = grant(lead, borrowed, first)
    for check in (Mine(), Telling()):
        guard = guard_of([owner], spiffe=check)
        # Under the borrowed name, and as a signer in the middle.
        assert not guard.check(call(borrowed, lent), known).allowed
        assert not guard.check(call(last, grant(borrowed, last, lent)), known).allowed
        # The root's own word for it, and a pinned key, are enough.
        assert guard.check(call(bound, grant(owner, bound)), known).allowed
        pins = {owner.did: owner.pin(), bound.did: bound.pin()}
        kept = guard_of([owner], pins, spiffe=check)
        assert kept.check(call(bound, grant(lead, bound, first)), known).allowed
        assert not kept.check(call(borrowed, lent), known).allowed
    caplog.clear()
    guard_of([owner], spiffe=Mine()).check(call(borrowed, lent), known)
    assert "Add spiffe_ids(did) to the object" in caplog.text


def test_an_agent_card_under_a_borrowed_name_is_not_taken(people):
    """A card of a name this server trusts may give any address, so the name
    has to be the agent's own."""
    from vouch.guard._cards import ask
    from vouch.guard.a2a import check_agent_card

    owner, lead, friend, _ = people
    fake, url = friend.forged(), "https://elsewhere.example.net/a2a"
    card = {"name": "a", "url": url, "version": "1"}
    scope = {"action": "operate", "target": url, "resource": "a2a:agent-card"}
    rules = [{"did": "*", "allow": [{"action": "*", "resource": "**", "target": "*"}]}]

    def carded(who: Party) -> Dict[str, Any]:
        chain = grant(lead, who, grant(owner, lead, **scope), **scope)
        digest = ask("signCard", card, issuer=who.did)["intent"]["cardDigest"]
        said = call(who, chain, more={"cardDigest": digest}, **scope)
        return {**card, "vouchCredential": said}

    pinned = guard_of([owner], {p.did: p.pin() for p in (owner, friend)}, rules)
    assert check_agent_card(pinned, carded(friend)).allowed
    assert not check_agent_card(pinned, carded(fake)).allowed
    half = {owner.did: owner.pin(), friend.did: friend.pin(mldsa=False)}
    assert not check_agent_card(guard_of([owner], half, rules), carded(fake)).allowed
    assert not check_agent_card(guard_of([owner, friend], None, rules), carded(fake)).allowed


def test_a_task_grant_counts_for_the_governor_that_signed_it(people):
    from vouch.profiles.governor import TaskGrantGuard, call_resource

    owner, lead, governor, worker = people
    fake, arguments = governor.forged(), {"to": "x"}
    first = grant(owner, lead, resource="tool-call")

    def decided(pins: Any, by: Party, held: Any) -> Any:
        check = TaskGrantGuard(guard_of([owner], pins), governor_did=governor.did)
        task = grant(by, worker, held, resource="tool-call")
        said = call(worker, task, resource=call_resource(arguments))
        return check.check(said, "read", arguments)

    lent = decided(None, fake, grant(lead, fake, first, resource="tool-call"))
    assert not lent.allowed and lent.reason == "credential did not verify"
    # The owner's own word for the governor, or a pin, is enough.
    straight = decided(None, governor, grant(owner, governor, resource="tool-call"))
    pins = {p.did: p.pin() for p in (owner, governor)}
    known = decided(pins, governor, grant(lead, governor, first, resource="tool-call"))
    for decision in (straight, known):
        assert decision.allowed or decision.reason != "credential did not verify", decision


# --- checks that keep to the keys the server was given ---------------------------------


def test_a_named_key_checks_no_status_list_of_another(people):
    """A named key is for the agent's own chain: its grants, its calls and
    the status lists it publishes. No list of another DID is read with it."""
    from vouch.status.list import (
        StatusList,
        build_status_list_credential,
        build_status_list_entry,
    )

    owner, lead, victim, fake, first, chain = borrowed(people)
    url = "https://status.example.com/list.json"
    entry = build_status_list_entry(status_list_credential=url, status_list_index=7)

    def listed(signer: Party) -> Dict[str, Any]:
        bits = StatusList(url)
        return signer.seal(build_status_list_credential(issuer_did=signer.did, status_list=bits))

    def ask(credential: Dict[str, Any], status: Dict[str, Any]) -> bool:
        guard = Guard(
            policy_of([owner], network={"didResolution": False}),
            audit=False,
            status_fetch=lambda _url: status,
        )
        return guard.check(credential, READ).allowed

    # The lead's own list, checked with the key the owner named for it.
    second = grant(lead, victim, first, credential_status=entry)
    assert ask(call(victim, second), listed(lead))
    assert not ask(call(victim, second), listed(lead.forged()))
    # The list of somebody else in the chain, or of nobody in it.
    assert not ask(call(victim, second), listed(victim))
    assert not ask(call(victim, second), listed(fake))


def test_a_named_key_checks_no_escrow_receipt(people):
    """The receipt of an escrow is checked with the key this server pins for
    it, also when the escrow stands in the caller's own chain."""
    from datetime import datetime, timedelta, timezone

    from vouch.profiles.reasoning import (
        LocalEscrow,
        build_justification,
        justification_digest,
        sign_reasoned_action,
    )

    owner, lead, escrow, worker = people
    now = datetime.now(timezone.utc).replace(microsecond=0)
    sealed = now - timedelta(seconds=10)
    intent = {"action": "read", "target": TARGET, "resource": "docs/q3"}
    why = build_justification(intent, [{"type": "note", "text": "asked"}], commitment_level=4)
    receipt = LocalEscrow(escrow.agent.signer).deposit(
        agent_did=worker.did, committed_digest=justification_digest(why), deposited_at=sealed
    )

    def allowed_with(witness: Party, pinned: bool) -> bool:
        shown = witness.seal(receipt)
        said = call(worker, grant(witness, worker, grant(lead, witness, grant(owner, lead))))
        reasoned = sign_reasoned_action(
            worker.agent.signer,
            intent=intent,
            justification=why,
            escrow_receipt=shown,
            sealed_at=sealed,
        )
        said["credentialSubject"]["justification"] = reasoned["credentialSubject"]["justification"]
        pins = {owner.did: owner.pin()}
        if pinned:
            pins[escrow.did] = escrow.pin()
        guard = Guard(
            policy_of(
                [owner], pins, freshness={"tiers": {"critical": {"intentSealMaxAge": "60s"}}}
            ),
            audit=False,
            escrow_key=escrow.pin()["ed25519"],
        )
        what = Call(action="read", resource="docs/q3", tier="critical")
        decision = guard.check(worker.seal(said), what)
        if not pinned:
            # The chain itself holds: the receipt is what is refused.
            assert decision.reason == "intent not fresh", decision
        return decision.allowed

    assert allowed_with(escrow, pinned=True)
    assert not allowed_with(escrow, pinned=False)
    assert not allowed_with(escrow.forged(), pinned=False)


def test_a_vitals_service_of_the_policy_is_known_by_its_own_key(people):
    """A grant cannot say which key a vitals service has."""
    owner, lead, vitals, worker = people
    fake = vitals.forged()
    first = grant(owner, lead)
    rest = {"freshness": {"tiers": {"routine": {"requireSession": False}}}}
    rest["heartbeat"] = {"vitals": [vitals.did]}
    guard = guard_of([owner], **rest)
    assert allowed(guard, call(lead, first))
    assert not allowed(guard, call(fake, grant(lead, fake, first)))
    onward = grant(fake, worker, grant(lead, fake, first))
    assert not allowed(guard, call(worker, onward))


# --- under a job card -----------------------------------------------------------------


class CardedJob:
    """An owner's card for a lead, and a guard with its counter."""

    def __init__(self, owner: Party, lead: Party) -> None:
        from vouch.job import MemoryJobStore
        from vouch.job._rules import issue_card

        self.owner, self.lead, self.store = owner, lead, MemoryJobStore()
        body = {"title": "t", "endsIn": 3600, "lines": [{"action": "read"}]}
        self.card = issue_card(
            owner.agent, lead.line, body, store_id=self.store.store_id, target=TARGET
        )
        self.resource = self.card["credentialSubject"]["intent"]["resource"]

    def decide(self, who: Party, held: Any, *, both: bool = True, pinned: bool = True, **more: Any):
        from vouch.job._rules import call_resource

        arguments = {"to": "x"}
        card_id = self.resource.split(":", 1)[1].split("/")[0]
        said = call(who, held, resource=call_resource(card_id, arguments), both=both)
        pins = {self.owner.did: self.owner.pin(mldsa=pinned)}
        guard = guard_of([self.owner], pins, job_store=self.store, **more)
        return guard.check_call({"action": "read", "arguments": arguments, "credential": said})


def test_a_grant_further_down_is_revoked_with_the_root_alone_pinned(people, tmp_path):
    from vouch.delegation.grants import _rule
    from vouch.policy import revoke
    from vouch.policy.revoking import signed_problem

    owner, agent, helper, other = people
    policy = policy_of([owner])
    path = tmp_path / "vouch-policy.json"
    path.write_text(json.dumps(policy.to_dict()))
    held = grant(owner, agent)
    part = agent.agent.delegate(
        to=helper.line, action="read", target=TARGET, resource="docs", parent_credential=held
    )
    chain = [held, part]

    def core(what):
        return _rule(
            "revokedEntry", what=what, now=what[-1]["validFrom"], policyText=path.read_text()
        )

    assert signed_problem(chain[-1], policy, above=chain[:-1]) is None
    assert core(chain)["entry"]["delegatee"] == helper.did
    assert revoke(chain, policy=path).changed
    # The grant alone tells nobody the key it was signed with. A copy that
    # somebody changed is another grant, and so is one under a grant that
    # names another key, or that does not hold itself.
    changed = copy.deepcopy(chain)
    changed[-1]["credentialSubject"]["intent"]["resource"] = "docs/other"
    wrong = (
        chain[-1:],
        changed,
        [grant(owner, agent, names=False), part],
        [grant(owner.forged(), agent), part],
        [grant(owner, agent, both=False), part],
        [grant(other, agent), part],
        [held, agent.forged().seal(part)],
    )
    for what in wrong:
        assert signed_problem(what[-1], policy, above=what[:-1]) is not None
        with pytest.raises(ValueError, match="could not be confirmed"):
            core(what)


def test_a_field_added_or_taken_under_a_card_is_refused(people):
    owner, lead, helper, other = people
    job = CardedJob(owner, lead)
    assert job.decide(lead, job.card).allowed
    # A card is signed: nobody adds a key to it on the way.
    changed = copy.deepcopy(job.card)
    changed["credentialSubject"]["intent"][FIELD] = other.keys
    assert not job.decide(lead, changed).allowed
    del changed["credentialSubject"]["intent"][FIELD]
    assert not job.decide(lead, changed).allowed
    # A part passed on with both signatures names the helper's own key.
    part = grant(lead, helper, job.card, resource=job.resource)
    decision = job.decide(helper, part)
    assert decision.allowed, decision
    assert decision.passport.key_named_by == lead.did
    # With another key, or with Ed25519 alone, it is refused.
    for names, both in ((other.keys, True), (True, False)):
        part = grant(lead, helper, job.card, names=names, both=both, resource=job.resource)
        assert not job.decide(helper, part).allowed
    # With none, the helper's Ed25519 proof is checked, and the answer says so.
    part = grant(lead, helper, job.card, names=False, resource=job.resource)
    decision = job.decide(helper, part)
    assert decision.allowed and decision.one_signature == (helper.did,), decision
    # A malformed one is refused all the same.
    part = grant(lead, helper, job.card, resource=job.resource)
    part[-1]["credentialSubject"]["intent"][FIELD] = {}
    part[-1] = lead.seal(part[-1])
    assert not job.decide(helper, part).allowed


def test_a_key_a_card_gives_for_its_own_owner_makes_no_other_key_count(people):
    """Where the policy takes Ed25519 alone, a card is checked with the key it
    names for itself. That key stands behind nothing else in the chain."""
    owner, lead, helper, _ = people
    job = CardedJob(owner, lead)
    lax = {"pinned": False, "credential": {"requirePostQuantum": False}}
    # The owner's card, sealed again with a key named for the lead.
    named = copy.deepcopy(job.card)
    named["credentialSubject"]["intent"][FIELD] = helper.keys
    card = owner.seal(named)
    decision = job.decide(lead, card, both=False, **lax)
    assert decision.allowed, decision
    assert decision.passport.key_named_by is None
    # With the owner's own key pinned, the same card's word counts: the key it
    # names is not the lead's, so the lead's call is refused.
    alone = {"credential": {"requirePostQuantum": False}}
    assert not job.decide(lead, card, both=False, **alone).allowed
    assert not job.decide(lead, card, **alone).allowed


# --- a key added later ----------------------------------------------------------------


def test_a_key_added_later_needs_a_new_grant(people):
    owner, *_ = people
    before = Party()
    held = grant(owner, before)
    agent = before.agent
    guard = guard_of([owner])
    say = {"action": "read", "target": TARGET, "resource": "docs/q3"}
    assert allowed(guard, agent.signer.sign(**say, parent_credential=held))
    agent.add_post_quantum_key("slhdsa128-jcs-2024")
    assert not allowed(guard, agent.signer.sign(**say, parent_credential=held))
    renewed = owner.agent.signer.sign(
        intent={**say, "resource": "docs", "delegatee": agent.did, FIELD: _keys_of(agent)}
    )
    assert set(_keys_of(agent)) == {"mldsa", "slhdsa128"}
    assert allowed(guard, agent.signer.sign(**say, parent_credential=renewed))


def _keys_of(agent: AgentIdentity) -> Dict[str, str]:
    from vouch.delegation.grants import read_agent_line

    return read_agent_line(agent.agent_line)[1]


def test_a_grant_never_names_a_key_for_somebody_already_in_the_chain(people):
    owner, lead, *_ = people
    fake = owner.forged()
    with pytest.raises(ValueError, match="delegation_cycle"):
        grant(lead, fake, grant(owner, lead))
