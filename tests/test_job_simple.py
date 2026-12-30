"""Job cards in a few lines: ``lead.helper(actions=[...])`` makes a helper
under the card, ``helper.sign_call(...)`` signs one call, and
``guard.check_call(request)`` decides it. The owner's requests are grouped,
the card's warnings read whole, the log says a repeated refusal once, a
missing or expired live pass is named, a copy that hands on what it may not
is named, and a replica comes back as an AgentIdentity.

Each test is adversarial: a changed argument, a widened helper, a forged
request, a copy that makes copies.
"""

from __future__ import annotations

import json
import logging
from typing import Any, Dict, List, Tuple

import pytest

from vouch import AgentIdentity, Guard
from vouch.job import MemoryJobStore
from vouch.job._report import request_lines
from vouch.policy import Rules

TARGET = "shop"
TOOLS = [
    {"name": "look_up_customer", "arguments": ["customer_id"]},
    {"name": "send_email", "arguments": ["to", "body"]},
    {"name": "deploy", "arguments": ["env"]},
]
PROMPT = "Look up 20 customers and send 1 email to asha@acme.com. Deploy when done"


@pytest.fixture(autouse=True)
def _own_home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("VOUCH_DIR", str(tmp_path / ".vouch"))
    monkeypatch.delenv("VOUCH_GRANT", raising=False)


def _job() -> Tuple[AgentIdentity, AgentIdentity, Dict[str, Any], Guard, MemoryJobStore]:
    owner = AgentIdentity(persist=False)
    lead = AgentIdentity(persist=False)
    store = MemoryJobStore()
    screens: List[str] = []
    card = owner.job_card(
        PROMPT,
        to=lead.did,
        tools=TOOLS,
        target=TARGET,
        approve=lambda screen, body: screens.append(screen) or True,
        store=store,
    )
    rules = Rules(target=TARGET, roots=[owner.did])
    for name in ("look_up_customer", "send_email", "deploy"):
        rules = rules.allow(name, resource="job:*/*")
    return owner, lead, card, Guard(rules, job_store=store), store


# --- C11 and C12: one line each ------------------------------------------------


def test_rams_story_one_lead_twenty_helpers_one_card():
    _owner, lead, card, guard, store = _job()
    helpers = [
        lead.helper(actions=["look_up_customer", "send_email"], parent_credential=card)
        for _ in range(20)
    ]
    assert len({h.did for h in helpers}) == 20
    looked = [
        guard.check_call(
            helpers[i % 20].sign_call("look_up_customer", customer_id=f"C{i}", target=TARGET)
        )
        for i in range(100)
    ]
    assert sum(d.allowed for d in looked) == 20
    assert {d.code for d in looked if not d.allowed} == {"job_full"}
    emails = [
        guard.check_call(h.sign_call("send_email", to="asha@acme.com", body="Done."))
        for h in helpers
    ]
    assert sum(d.allowed for d in emails) == 1
    deploy = guard.check_call(lead.sign_call("deploy", parent_credential=card, env="prod"))
    assert deploy.code == "job_ask"
    family = store.read()["members"]
    assert {h.did for h in helpers} <= {m["did"] for m in family}


def test_a_helper_of_a_helper_counts_with_the_family_and_needs_no_card():
    _owner, lead, card, guard, store = _job()
    helper = lead.helper(actions=["look_up_customer"], parent_credential=card)
    grand = helper.helper(actions=["look_up_customer"])
    assert guard.check_call(grand.sign_call("look_up_customer", customer_id="C1")).allowed
    assert guard.check_call(helper.sign_call("look_up_customer", customer_id="C2")).allowed
    assert store.read()["lines"][0]["n"] == 2


def test_a_helper_is_never_wider_than_the_agent_that_made_it():
    _owner, lead, card, _guard, _store = _job()
    helper = lead.helper(actions=["look_up_customer"], parent_credential=card)
    with pytest.raises(ValueError):
        helper.helper(actions=["send_email"])
    with pytest.raises(ValueError, match="does not give it 'send_email'"):
        helper.sign_call("send_email", to="asha@acme.com", body="x")
    with pytest.raises(ValueError, match="not on this job card"):
        helper.sign_call("wire_money", amount=5)
    with pytest.raises(ValueError, match="'shop'"):
        helper.sign_call("look_up_customer", customer_id="C1", target="prod")
    with pytest.raises(ValueError, match="list of tool names"):
        lead.helper(actions="look_up_customer", parent_credential=card)  # type: ignore[arg-type]


def test_an_agent_with_no_card_signs_no_call():
    lead = AgentIdentity(persist=False)
    with pytest.raises(ValueError, match="holds no job card"):
        lead.sign_call("look_up_customer", customer_id="C1")
    with pytest.raises(ValueError, match="holds no job card"):
        lead.helper(actions=["look_up_customer"])


def test_the_card_comes_from_vouch_grant(tmp_path, monkeypatch):
    _owner, lead, card, guard, _store = _job()
    path = tmp_path / "card.json"
    path.write_text(json.dumps(card))
    monkeypatch.setenv("VOUCH_GRANT", str(path))
    helper = lead.helper(actions=["look_up_customer"])
    assert guard.check_call(helper.sign_call("look_up_customer", customer_id="C1")).allowed


def test_changed_arguments_are_refused_and_take_no_slot():
    _owner, lead, card, guard, store = _job()
    helper = lead.helper(actions=["look_up_customer"], parent_credential=card)
    request = helper.sign_call("look_up_customer", customer_id="C1")
    request["arguments"]["customer_id"] = "C2"
    decision = guard.check_call(request)
    assert not decision.allowed
    assert decision.detail == "intent.resource does not match these arguments"
    assert store.read()["lines"] == []


def test_a_forged_or_odd_request_is_refused_and_never_raises():
    _owner, lead, card, guard, _store = _job()
    good = lead.sign_call("look_up_customer", parent_credential=card, customer_id="C1")
    no_credential = {k: v for k, v in good.items() if k != "credential"}
    extra = dict(good, resource="job:x")
    other_action = dict(good, action="deploy")
    for request, reason in [
        (no_credential, "no credential"),
        (extra, "credential does not match request"),
        (other_action, "credential does not match request"),
        ("not json", "credential does not match request"),
        (b"\xff\xfe", "credential does not match request"),
        (None, "credential does not match request"),
        ([good], "credential does not match request"),
        (json.dumps(dict(good, credential="text")), "credential not readable"),
    ]:
        decision = guard.check_call(request)
        assert not decision.allowed and decision.reason == reason, (request, decision)
    # The same signed call twice: the second is refused, and counts nothing.
    assert guard.check_call(json.dumps(good)).allowed
    assert not guard.check_call(good).allowed


def test_a_card_from_someone_the_guard_does_not_trust_is_refused():
    _owner, _lead, _card, guard, _store = _job()
    stranger, lead = AgentIdentity(persist=False), AgentIdentity(persist=False)
    fake = stranger.job_card(
        PROMPT,
        to=lead.did,
        tools=TOOLS,
        target=TARGET,
        approve=lambda s, b: True,
        store=MemoryJobStore(),
    )
    request = lead.sign_call("look_up_customer", parent_credential=fake, customer_id="C1")
    assert not guard.check_call(request).allowed


# --- C13: requests in groups ------------------------------------------------------


def test_the_owner_sees_one_entry_per_full_limit_and_the_ask_first():
    _owner, lead, card, guard, store = _job()
    helpers = [
        lead.helper(actions=["look_up_customer", "send_email"], parent_credential=card)
        for _ in range(20)
    ]
    for i in range(100):
        guard.check_call(helpers[i % 20].sign_call("look_up_customer", customer_id=f"C{i}"))
    for h in helpers:
        guard.check_call(h.sign_call("send_email", to="asha@acme.com", body="Done."))
    guard.check_call(lead.sign_call("deploy", parent_credential=card, env="prod"))
    lines = request_lines(store.read(), card)
    entries = [line for line in lines if not line.startswith("  - ")]
    # One entry per line, each agent once under it: 1 + 20 + 19 agents.
    assert len(entries) == 3, lines
    assert len(lines) == 3 + 1 + 20 + 19, lines
    assert lines[0] == "deploy: 1 call from 1 agent waits for you, because it needs your yes."
    assert lines[1] == (
        f"  - {lead.did} asked 1 time. Say yes to its first with: vouch job approve 100"
    )
    assert entries[1] == (
        "look_up_customer: 80 calls from 20 agents wait for you, "
        "because its limit of 20 is reached."
    )
    assert entries[2] == (
        "send_email: 19 calls from 19 agents wait for you, because its limit of 1 is reached."
    )
    assert (
        f"  - {helpers[0].did} asked 4 times. Say yes to its first with: vouch job approve 1"
        in lines
    )


# --- C14: the card's warning ----------------------------------------------------------


def test_a_full_stop_after_an_address_raises_no_warning_and_a_look_alike_still_does():
    from vouch.job._rules import rule

    for text in (
        "send 1 email to asha@acme.com.",
        "acme.com,",
        "(acme.com)",
        "email asha@acme.com; then stop",
    ):
        assert rule("job.lookAlike", text=text)["warning"] is None, text
    warned = rule("job.lookAlike", text="send 1 email to asha@acme.com.evil.io.")["warning"]
    assert warned == "names the domain acme.com.evil.io, which only starts like a familiar one"
    screens: List[str] = []
    owner, lead = AgentIdentity(persist=False), AgentIdentity(persist=False)
    owner.job_card(
        "send 1 email to asha@acme.com.evil.io.",
        to=lead.did,
        tools=TOOLS,
        target=TARGET,
        approve=lambda screen, body: screens.append(screen) or True,
        store=MemoryJobStore(),
    )
    assert (
        "Check the title: it names the domain acme.com.evil.io, which only starts like a "
        "familiar one." in screens[0]
    )


# --- C15: fewer log lines ----------------------------------------------------------------


def test_twenty_helpers_say_minted_once_and_one_helpers_repeated_refusal_is_counted(caplog):
    import vouch.agent as agent_module

    _owner, lead, card, guard, _store = _job()
    before = agent_module._minted_count
    with caplog.at_level(logging.WARNING, logger="vouch"):
        helpers = [lead.helper(actions=["send_email"], parent_credential=card) for _ in range(20)]
        # One email to Asha is allowed; one helper then asks eight times.
        for h in [helpers[0]] + [helpers[1]] * 8:
            guard.check_call(h.sign_call("send_email", to="asha@acme.com", body="x"))
    assert agent_module._minted_count == before + 20
    assert "minted identity" not in caplog.text
    denies = [r.getMessage() for r in caplog.records if "DENY" in r.getMessage()]
    assert len(denies) == 5, denies
    # Adversarial: every other helper's refusal is its own, said in full,
    # even after the first used up its five lines.
    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="vouch"):
        for h in helpers[2:]:
            guard.check_call(h.sign_call("send_email", to="asha@acme.com", body="x"))
    assert sum("DENY " in r.getMessage() for r in caplog.records) == 18
    # The count names who was refused.
    who = denies[0].split()[1]
    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="vouch"):
        guard._deny_lines.flush()
    assert [r.getMessage().split("  ")[:2] for r in caplog.records] == [["DENY x3", who]]
    # Verbose: every line.
    caplog.clear()
    with caplog.at_level(logging.DEBUG, logger="vouch"):
        for h in helpers[:3]:
            guard.check_call(h.sign_call("send_email", to="asha@acme.com", body="y"))
    assert sum("DENY " in r.getMessage() for r in caplog.records) == 3


# --- C16: which live pass problem, and a copy that hands on --------------------------------


def test_a_missing_live_pass_is_named_as_missing():
    from vouch.guard._freshness import _session_refusal

    class Tier:
        require_session = True
        trust_threshold = 0.5

    from datetime import datetime, timezone

    refused = _session_refusal(
        tier=Tier,
        live_pass=None,
        issuer="did:key:z6Mkx",
        issuer_key=None,
        vitals_keys={},
        quorum=1,
        revoked_list=None,
        now=datetime.now(timezone.utc),
        clock_skew=60,
    )
    assert refused == ("no live session", "live_pass_missing", "no live pass came with the call")
    refused = _session_refusal(
        tier=Tier,
        live_pass={"type": ["LivePass"]},
        issuer="did:key:z6Mkx",
        issuer_key=None,
        vitals_keys={"did:key:z6Mkv": b"\x01" * 32},
        quorum=1,
        revoked_list=None,
        now=datetime.now(timezone.utc),
        clock_skew=60,
    )
    assert refused is not None and refused[2] == "the live pass did not verify"


def test_live_pass_details_have_their_own_help():
    from vouch.guard._engine import Decision

    missing = Decision(False, "no live session", "no live pass came with the call")
    expired = Decision(False, "no live session", "the live pass has expired")
    assert missing.help and expired.help and missing.help != expired.help
    assert "none came" in missing.help and "run out" in expired.help


def test_a_copy_that_makes_a_copy_is_refused_with_its_reason():
    from vouch.delegation.replica import issue_replica_identity

    _owner, lead, card, guard, store = _job()
    replica, _chain = issue_replica_identity(lead, parent_credential=card)
    assert isinstance(replica, AgentIdentity)
    # Under the card, a replica's helper works, and counts with the family.
    helper = replica.helper(actions=["look_up_customer"])
    assert guard.check_call(helper.sign_call("look_up_customer", customer_id="C1")).allowed
    assert guard.check_call(replica.sign_call("look_up_customer", customer_id="C2")).allowed
    assert store.read()["lines"][0]["n"] == 2
    members = {m["did"]: m.get("parent") for m in store.read()["members"]}
    assert members[helper.did] == replica.did
    # A replica of the replica is refused when it is signed.
    with pytest.raises(ValueError, match="replica_chain_too_long"):
        issue_replica_identity(replica)
    # Made by hand anyway (an SDK without the rule), the guard names why.
    from vouch.delegation.grants import REPLICA_OF
    from vouch.job._rules import call_resource

    copy = AgentIdentity(persist=False)
    forged = replica.signer.sign(
        intent={
            "action": ["look_up_customer"],
            "target": TARGET,
            "resource": card["credentialSubject"]["intent"]["resource"],
            "delegatee": copy.did,
            REPLICA_OF: replica.did,
        }
    )
    from vouch.delegation.grants import grant_digest

    body = {k: v for k, v in forged.items() if k != "proof"}
    body["credentialSubject"]["parentGrantDigest"] = grant_digest(replica._held[-1])
    from vouch.crypto import data_integrity

    body["proof"] = data_integrity.build_proof(
        body, replica.signer._raw_priv, replica.signer.verification_method_id()
    )
    chain = [*replica._held, body]  # grant_chain refuses this chain itself
    args = {"customer_id": "C3"}
    card_id = card["credentialSubject"]["intent"]["resource"][len("job:") :]
    intent = {
        "action": "look_up_customer",
        "target": TARGET,
        "resource": call_resource(card_id, args),
    }
    from vouch.delegation.grants import chain_links

    call = copy.signer.sign(**intent, delegation_chain=chain_links(chain, intent))
    decision = guard.check_call(
        {"action": "look_up_customer", "arguments": args, "credential": call}
    )
    assert not decision.allowed
    assert decision.detail == (
        "a copy of an agent cannot hand this on: ask the agent it was copied from"
    ), decision
    assert decision.help and "copy" in decision.help


def test_without_a_card_a_replica_still_hands_nothing_on():
    from vouch.delegation.replica import issue_replica_identity

    parent = AgentIdentity(persist=False)
    replica, grant = issue_replica_identity(
        parent, action="read", target="inbox", resource="https://mail.example/inbox"
    )
    assert isinstance(replica, AgentIdentity) and replica.did != parent.did
    with pytest.raises(ValueError, match="replica_chain_too_long"):
        replica.delegate(to=AgentIdentity(persist=False).did, action="read")
    # The replica works under its grant with no parent_credential.
    call = replica.sign(action="read", target="inbox", resource="https://mail.example/inbox/1")
    import vouch

    assert vouch.verify(call, trusted_roots=[parent.did]).valid
    with pytest.raises(TypeError):
        issue_replica_identity(parent, action="read", target="i", resource="r", replica="x")


def test_the_lead_keeps_the_card_it_was_given_once():
    _owner, lead, card, guard, _store = _job()
    first = lead.helper(actions=["look_up_customer"], parent_credential=card)
    second = lead.helper(actions=["look_up_customer"])
    assert first.did != second.did
    assert guard.check_call(second.sign_call("look_up_customer", customer_id="C1")).allowed
    assert guard.check_call(lead.sign_call("look_up_customer", customer_id="C2")).allowed
    # A grant that is not a job card makes no helper.
    plain = AgentIdentity(persist=False)
    grant = _owner.delegate(to=plain.did, action="read", target=TARGET, resource="files")
    with pytest.raises(ValueError, match="no job card"):
        plain.helper(actions=["read"], parent_credential=grant)


def test_check_call_takes_what_came_with_the_call():
    from vouch.guard._engine import Call

    _owner, lead, card, guard, _store = _job()
    request = lead.sign_call("look_up_customer", parent_credential=card, customer_id="C1")
    seen: List[Call] = []
    real = guard.check

    def spy(credential, call):
        seen.append(call)
        return real(credential, call)

    guard.check = spy  # type: ignore[method-assign]
    passed = {"type": ["VerifiableCredential", "LivePass"]}
    guard.check_call(request, live_pass=passed)
    assert seen[0].live_pass == passed and seen[0].arguments == {"customer_id": "C1"}
    # The request alone says what the call is.
    for name in ("action", "resource", "arguments"):
        with pytest.raises(TypeError, match="from the request alone"):
            guard.check_call(request, **{name: "x"})
    with pytest.raises(TypeError):
        guard.check_call(request, no_such_option=1)


def test_a_guard_that_needs_a_live_pass_names_a_missing_one_through_check_call():
    owner, lead = AgentIdentity(persist=False), AgentIdentity(persist=False)
    store = MemoryJobStore()
    card = owner.job_card(
        PROMPT, to=lead.did, tools=TOOLS, target=TARGET, approve=lambda s, b: True, store=store
    )
    vitals = AgentIdentity(persist=False)
    from vouch import Policy

    policy = Policy.from_dict(
        {
            "version": 1,
            "target": TARGET,
            "trust": {"roots": [owner.did]},
            "heartbeat": {"vitals": [vitals.did]},
            "freshness": {"tiers": {"routine": {"requireSession": True}}},
            "rules": [
                {"did": "*", "allow": [{"action": "look_up_customer", "resource": "job:*/*"}]}
            ],
        }
    )
    guard = Guard(policy, job_store=store)
    request = lead.sign_call("look_up_customer", parent_credential=card, customer_id="C1")
    decision = guard.check_call(request)
    assert decision.reason == "no live session"
    assert decision.detail == "no live pass came with the call"
    assert store.read()["lines"] == []


def test_a_refusal_prints_in_full_again_in_each_new_window(caplog, monkeypatch):
    import vouch.guard._engine as engine

    at = [1000.0]
    monkeypatch.setattr(engine.time, "monotonic", lambda: at[0])
    lines = engine.RepeatedLines(logging.getLogger("vouch.test.repeated"))
    key = ("did:key:z6MkA", "sha256:a", "sha256:r", "job limit reached")
    with caplog.at_level(logging.WARNING, logger="vouch.test.repeated"):
        for _ in range(7):
            lines.say(key, "DENY   %s", "A")
        assert len(caplog.records) == 5
        # The window ends: its count is said, and the next five print in full.
        at[0] += lines.WINDOW
        for _ in range(5):
            lines.say(key, "DENY   %s", "A")
        said = [r.getMessage() for r in caplog.records]
        assert said[5].startswith("DENY x2  did:key:z6MkA  sha256:a  sha256:r  job limit reached")
        assert said[6:] == ["DENY   A"] * 5
        # Another caller, or another resource, is another refusal.
        lines.say(("did:key:z6MkB",) + key[1:], "DENY   %s", "B")
        lines.say(key[:2] + ("sha256:other", key[3]), "DENY   %s", "A other")
        assert [r.getMessage() for r in caplog.records][-2:] == ["DENY   B", "DENY   A other"]
