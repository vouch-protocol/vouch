"""Job cards at the MCP signer: a call signed under a card carries the job
resource made from the call's arguments, a call the card does not allow is
never signed, and ``job_status`` shows the counts and the waiting requests.

The vectors in ``test-vectors/job/wire.json`` are played through the tool's
own path, then the signed calls go to a Python guard counting in the folder
store, the way an MCP server checks them. The adversarial cases: a call off
the card, one over the limit, an approval used twice, a tampered card, a
ruled argument left out and an argument name in other letter case.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any, Dict, List

import pytest

pytest.importorskip("mcp", reason="MCP SDK not installed")

from vouch import AgentIdentity, Guard  # noqa: E402
from vouch.crypto import multikey  # noqa: E402
from vouch.guard import Refused, require  # noqa: E402
from vouch.job import FileJobStore, approve_request  # noqa: E402
from vouch.job._rules import issue_card, new_ids, rule  # noqa: E402
from vouch.keys import generate_identity  # noqa: E402
from vouch.policy import Rules  # noqa: E402
from vouch.signer import Signer  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
WIRE = json.loads((REPO / "test-vectors" / "job" / "wire.json").read_text("utf-8"))
TARGET = "acme-dev"
ACTIONS = ("crm_lookup", "send_email", "deploy", "run_tests", "payroll")
BODY: Dict[str, Any] = {
    "title": "Look up 2 customers and email Asha",
    "endsIn": 3600,
    "lines": [
        {"action": "run_tests"},
        {"action": "crm_lookup", "different": "customer_id", "max": 2},
        {"action": "send_email", "max": 1, "where": {"to": {"value": "asha@acme.com"}}},
        {"action": "deploy", "ask": True},
    ],
}


@pytest.fixture(autouse=True)
def _own_home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("VOUCH_DIR", str(tmp_path / ".vouch"))
    monkeypatch.delenv("VOUCH_GRANT", raising=False)


def _did_key_signer() -> Signer:
    kp = generate_identity()
    raw = base64.urlsafe_b64decode(json.loads(kp.public_key_jwk)["x"] + "==")
    return Signer(
        private_key=kp.private_key_jwk, did="did:key:" + multikey.encode_ed25519_public(raw)
    )


@pytest.fixture
def server(monkeypatch, tmp_path):
    """The MCP signer's tools, signing as their own did:key, with rules that
    let it sign any call under a job card."""
    from vouch.autosign import reset_default_signer
    from vouch.servers import mcp_signer as server

    me = _did_key_signer()
    monkeypatch.setenv("VOUCH_KEY", me._key.export_private())
    monkeypatch.setenv("VOUCH_DID", me.did)
    allow = [{"action": a, "target": TARGET, "resource": "job:*/*"} for a in ACTIONS]
    path = tmp_path / "rules.json"
    path.write_text(json.dumps({"version": 1, "rules": [{"did": me.did, "allow": allow}]}))
    server._use_policy(str(path))
    reset_default_signer()
    server.did = me.did  # type: ignore[attr-defined]
    yield server
    reset_default_signer()
    server._policy_cache.clear()


class Job:
    """An owner's card for the MCP signer, counted in a folder store, and a
    guard with tools behind it, as an MCP server holds them."""

    def __init__(self, server: Any, body: Dict[str, Any] = BODY) -> None:
        did = server.did
        self.owner = AgentIdentity(persist=False)
        # The server shows a card a caller passes only when it trusts the owner.
        server._amend_policy(trust={"roots": [self.owner.did]})
        self.store = FileJobStore(new_ids()["storeId"], create=True)
        self.card = issue_card(self.owner, did, body, store_id=self.store.store_id, target=TARGET)
        rules = Rules(target=TARGET, roots=[self.owner.did])
        for action in ACTIONS:
            rules = rules.allow(action, resource="job:*/*")
        guard = Guard(rules, job_store=self.store)
        self.ran: List[str] = []
        ran = self.ran

        @require(guard)
        def crm_lookup(customer_id: str) -> str:
            ran.append(f"crm_lookup:{customer_id}")
            return customer_id

        @require(guard)
        def send_email(to: str) -> str:
            ran.append(f"send_email:{to}")
            return to

        @require(guard)
        def deploy(env: str) -> str:
            ran.append(f"deploy:{env}")
            return env

        self.tools = {"crm_lookup": crm_lookup, "send_email": send_email, "deploy": deploy}


def _sign(server: Any, card: Any, action: str, **arguments: Any) -> str:
    return server.sign(
        action=action, target=TARGET, parent=json.dumps(card), arguments=json.dumps(arguments)
    )


def _run(job: Job, signed: str, action: str, **arguments: Any) -> Any:
    credential = json.loads(signed)
    return job.tools[action](credential=credential, **arguments)


def _code(job: Job, signed: str, action: str, **arguments: Any) -> str:
    try:
        _run(job, signed, action, **arguments)
    except Refused as refused:
        return str(refused.decision.code)
    return "allowed"


# ---------------------------------------------------------------------------
# The shared vectors, through the tool's own path
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("case", WIRE["callResource"], ids=lambda c: json.dumps(c["arguments"]))
def test_the_call_resource_is_the_vectors(case):
    from vouch.servers import mcp_signer as server

    grant = {"credentialSubject": {"intent": {"resource": f"job:{case['cardId']}"}}}
    resource, problem = server._job_resource(
        grant, "crm_lookup", TARGET, "", json.dumps(case["arguments"])
    )
    assert problem is None
    assert resource == case["resource"]


@pytest.mark.parametrize(
    "case",
    WIRE["check"],
    ids=lambda c: c.get("what") or c["call"]["action"] + "-" + c["check"]["kind"],
)
def test_the_wire_checks_decide_before_anything_is_signed(case):
    from vouch.servers import mcp_signer as server

    chain = [
        link["parentCredential"]
        for link in case["credential"]["credentialSubject"]["delegationChain"]
    ]
    call = case["call"]
    resource, problem = server._job_resource(
        chain, call["action"], call["target"], "", json.dumps(call["arguments"])
    )
    if case["check"]["kind"] == "refused":
        assert resource == ""
        # The core's own words, as the JSON refusal every signing tool gives.
        said = json.loads(server.with_help(problem))
        assert said["reason"] == case["check"]["refusal"]["reason"]
        assert said["detail"] == case["check"]["refusal"]["detail"]
        assert said["code"] == case["check"]["refusal"]["code"]
        assert said["help"]
    else:
        assert problem is None
        assert resource == call["resource"]


# ---------------------------------------------------------------------------
# Signing under a card, and the guard counting what was signed
# ---------------------------------------------------------------------------


def test_a_call_under_the_card_signs_the_job_resource_and_runs_once_counted(server):
    job = Job(server)
    signed = _sign(server, job.card, "crm_lookup", customer_id="C1")
    intent = json.loads(signed)["credentialSubject"]["intent"]
    card_id = job.card["credentialSubject"]["intent"]["resource"].split(":", 1)[1]
    expected = rule("job.callResource", cardId=card_id, arguments={"customer_id": "C1"})
    assert intent["resource"] == expected["resource"]
    assert _run(job, signed, "crm_lookup", customer_id="C1") == "C1"
    assert job.ran == ["crm_lookup:C1"]
    # The same signed call again is a replay: it takes no second slot.
    assert _code(job, signed, "crm_lookup", customer_id="C1") != "allowed"
    assert [line["values"] for line in job.store.read()["lines"]] == [1]


def test_signed_arguments_must_be_the_ones_the_tool_runs_with(server):
    job = Job(server)
    signed = _sign(server, job.card, "crm_lookup", customer_id="C1")
    assert _code(job, signed, "crm_lookup", customer_id="C2") != "allowed"
    assert job.ran == []
    assert job.store.read()["lines"] == []


def test_a_call_off_the_card_is_never_signed(server):
    job = Job(server)
    said = json.loads(_sign(server, job.card, "payroll"))
    assert said["error"] == "refused"
    assert said["reason"] == "outside the job card"
    assert said["code"] == "job_outside"
    assert "payroll" in said["detail"]
    assert said["help"].startswith("The job card the owner approved does not allow this call.")


def test_over_the_limit_the_guard_refuses_and_the_slot_is_not_taken(server):
    job = Job(server)
    first = _sign(server, job.card, "send_email", to="asha@acme.com")
    assert _run(job, first, "send_email", to="asha@acme.com") == "asha@acme.com"
    second = _sign(server, job.card, "send_email", to="asha@acme.com")
    assert _code(job, second, "send_email", to="asha@acme.com") == "job_full"
    assert job.ran == ["send_email:asha@acme.com"]
    shown = server.job_status(parent=json.dumps(job.card))
    assert "send_email: 1 of 1 calls to send_email used" in shown
    assert (
        "send_email: 1 call from 1 agent waits for you, because its limit of 1 is reached." in shown
    ), shown
    assert "Say yes to its first with: vouch job approve 1" in shown, shown
    assert "vouch job approve" in shown


def test_an_approval_lets_one_call_go_once(server):
    job = Job(server)
    signed = _sign(server, job.card, "deploy", env="prod")
    assert _code(job, signed, "deploy", env="prod") == "job_ask"
    approve_request(job.owner, job.store, 1, job.card)
    again = _sign(server, job.card, "deploy", env="prod")
    assert _run(job, again, "deploy", env="prod") == "prod"
    reused = _sign(server, job.card, "deploy", env="prod")
    assert _code(job, reused, "deploy", env="prod") == "job_ask"
    assert job.ran == ["deploy:prod"]


def test_a_tampered_card_is_refused_and_not_shown(server):
    job = Job(server)
    tampered = json.loads(json.dumps(job.card))
    tampered["credentialSubject"]["intent"]["policy"]["job"]["title"] = "Anything goes"
    signed = _sign(server, tampered, "crm_lookup", customer_id="C1")
    if not signed.startswith("Error"):
        assert _code(job, signed, "crm_lookup", customer_id="C1") != "allowed"
    assert job.ran == []
    assert job.store.read()["lines"] == []
    assert "does not check out" in server.job_status(parent=json.dumps(tampered))


def test_a_value_that_only_looks_like_the_allowed_one_is_refused(server):
    job = Job(server)
    # The first letter is a Cyrillic a.
    said = json.loads(_sign(server, job.card, "send_email", to="\u0430sha@acme.com"))
    assert (said["reason"], said["code"]) == ("outside the job card", "job_outside")


def test_a_ruled_argument_left_out_is_refused(server):
    job = Job(server)
    said = json.loads(_sign(server, job.card, "send_email"))
    assert (said["reason"], said["code"]) == ("outside the job card", "job_outside")


def test_an_argument_name_in_other_letter_case_is_refused(server):
    job = Job(server)
    out = server.sign(
        action="send_email",
        target=TARGET,
        parent=json.dumps(job.card),
        arguments=json.dumps({"to": "asha@acme.com", "To": "eve@evil.example"}),
    )
    said = json.loads(out)
    assert (said["reason"], said["code"]) == (
        "arguments do not match the credential",
        "job_arguments_mismatch",
    )
    assert "differ only in letter case" in said["detail"]
    assert job.store.read()["lines"] == []


# ---------------------------------------------------------------------------
# What the tool asks for, and what it refuses
# ---------------------------------------------------------------------------


def test_under_a_card_the_arguments_are_needed_and_the_resource_is_not_taken(server):
    job = Job(server)
    out = server.sign(action="crm_lookup", target=TARGET, parent=json.dumps(job.card))
    assert out == f"Error issuing Vouch Credential: {server.JOB_ARGUMENTS_NEEDED}"
    out = server.sign(
        action="crm_lookup",
        target=TARGET,
        resource="job:x/sha256:" + "0" * 64,
        parent=json.dumps(job.card),
        arguments="{}",
    )
    assert out == f"Error issuing Vouch Credential: {server.JOB_RESOURCE_GIVEN}"
    for bad in ("[1]", "not json", '"C1"'):
        out = server.sign(
            action="crm_lookup", target=TARGET, parent=json.dumps(job.card), arguments=bad
        )
        assert out.startswith("Error issuing Vouch Credential: 'arguments'")


def test_arguments_without_a_card_are_refused(server):
    out = server.sign(action="crm_lookup", target=TARGET, arguments='{"customer_id": "C1"}')
    assert out == f"Error issuing Vouch Credential: {server.JOB_ARGUMENTS_UNUSED}"


def test_the_operator_grant_is_used_when_it_is_a_card(server, tmp_path, monkeypatch):
    job = Job(server)
    path = tmp_path / "card.json"
    path.write_text(json.dumps(job.card))
    monkeypatch.setenv("VOUCH_GRANT", str(path))
    signed = server.sign(action="crm_lookup", target=TARGET, arguments='{"customer_id": "C7"}')
    assert _run(job, signed, "crm_lookup", customer_id="C7") == "C7"
    shown = server.job_status()
    assert shown.splitlines()[0] == f"{job.store.store_id}  {BODY['title']}"
    assert "crm_lookup: 1 of 2 customers used" in shown


# ---------------------------------------------------------------------------
# job_status
# ---------------------------------------------------------------------------


def test_job_status_without_a_card_says_so(server):
    assert server.job_status() == server.NO_JOB_CARD


def test_job_status_names_a_store_that_is_not_here(server):
    owner = AgentIdentity(persist=False)
    server._amend_policy(trust={"roots": [owner.did]})
    card = issue_card(owner, server.did, BODY, store_id=new_ids()["storeId"], target=TARGET)
    shown = server.job_status(parent=json.dumps(card))
    assert "not on this computer" in shown


def test_job_status_shows_only_a_card_for_this_server(server):
    owner = AgentIdentity(persist=False)
    other = AgentIdentity(persist=False)
    server._amend_policy(trust={"roots": [owner.did]})
    store = FileJobStore(new_ids()["storeId"], create=True)
    card = issue_card(owner, other.did, BODY, store_id=store.store_id, target=TARGET)
    assert "not for this server" in server.job_status(parent=json.dumps(card))


def test_job_status_shows_no_card_a_stranger_made_up(server):
    # A real job on this computer, and a card of the caller's own naming its counter.
    job = Job(server)
    stranger = AgentIdentity(persist=False)
    made_up = issue_card(stranger, server.did, BODY, store_id=job.store.store_id, target=TARGET)
    shown = server.job_status(parent=json.dumps(made_up))
    assert "not one this server's policy trusts" in shown
    assert job.store.store_id not in shown


def test_the_owner_actions_are_not_tools(server):
    import asyncio

    names = {t.name for t in asyncio.run(server.mcp.list_tools())}
    assert "job_status" in names
    assert not {n for n in names if "approve" in n or n.startswith("job_") and n != "job_status"}
