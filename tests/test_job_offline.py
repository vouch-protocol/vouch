"""A job on one computer makes no network call.

Everything a job card needs on one computer, from the prompt to the stop, is
done here with every way of reaching the network shut: the suggester, the
owner's signature, the file counter, the guard for free, limited and ask
lines, the owner's yes, the family view and the stop. A call to connect, to
look up a name or to open a socket of any network family fails the test.
"""

from __future__ import annotations

import socket
from typing import Any, Dict, List

import pytest

from vouch import AgentIdentity, Guard
from vouch.guard import Refused, require
from vouch.job import FileJobStore, approve_request
from vouch.job._rules import call_resource, rule
from vouch.policy import Rules

TARGET = "acme-dev"


@pytest.fixture(autouse=True)
def _own_home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("VOUCH_DIR", str(tmp_path / ".vouch"))
    monkeypatch.delenv("VOUCH_GRANT", raising=False)
    monkeypatch.delenv("VOUCH_KEY", raising=False)


@pytest.fixture
def no_network(monkeypatch):
    """Shut every way out. Returns the list of tries, which must stay empty."""
    tries: List[str] = []
    real_socket = socket.socket

    def refuse(what: str):
        def stub(*args: Any, **kwargs: Any) -> Any:
            tries.append(f"{what}{args!r}")
            raise OSError(f"no network in this test: {what}")

        return stub

    class NoNetSocket(real_socket):
        def __init__(self, family: int = -1, *args: Any, **kwargs: Any) -> None:
            if family in (socket.AF_INET, socket.AF_INET6, -1):
                tries.append(f"socket({family})")
                raise OSError("no network in this test: socket")
            super().__init__(family, *args, **kwargs)

    monkeypatch.setattr(socket, "socket", NoNetSocket)
    monkeypatch.setattr(socket, "create_connection", refuse("create_connection"))
    monkeypatch.setattr(socket, "getaddrinfo", refuse("getaddrinfo"))
    monkeypatch.setattr(socket, "gethostbyname", refuse("gethostbyname"))
    return tries


def test_a_whole_job_on_one_computer_makes_no_network_call(tmp_path, no_network):
    owner = AgentIdentity(persist=False)
    lead = AgentIdentity(persist=False)
    store = FileJobStore(rule("job.newIds")["storeId"], folder=str(tmp_path / "store"), create=True)
    tools = [
        {"name": "run_tests"},
        {"name": "crm_lookup", "arguments": ["customer_id"]},
        {"name": "deploy", "arguments": ["env"]},
    ]
    card = owner.job_card(
        "Fix the login bug, look up 2 customers, then deploy",
        to=lead.did,
        tools=tools,
        target=TARGET,
        approve=lambda screen, body: True,
        store=store,
    )
    job = card["credentialSubject"]["intent"]["policy"]["job"]
    card_id = card["credentialSubject"]["intent"]["resource"].split(":", 1)[1]
    rules = Rules(target=TARGET, roots=[owner.did])
    for action in ("run_tests", "crm_lookup", "deploy"):
        rules = rules.allow(action, resource="job:*/*")
    guard = Guard(rules, job_store=store, audit=False)
    ran: List[str] = []

    @require(guard)
    def run_tests() -> str:
        ran.append("run_tests")
        return "ok"

    @require(guard)
    def crm_lookup(customer_id: str) -> str:
        ran.append(customer_id)
        return customer_id

    @require(guard)
    def deploy(env: str) -> str:
        ran.append(env)
        return env

    def signed(action: str, **arguments: Any) -> Dict[str, Any]:
        return lead.sign(
            action=action,
            target=TARGET,
            resource=call_resource(card_id, arguments),
            parent_credential=card,
        )

    assert any(line["action"] == "crm_lookup" and line.get("max") == 2 for line in job["lines"])
    run_tests(credential=signed("run_tests"))
    crm_lookup(credential=signed("crm_lookup", customer_id="C1"), customer_id="C1")
    crm_lookup(credential=signed("crm_lookup", customer_id="C2"), customer_id="C2")
    with pytest.raises(Refused) as full:
        crm_lookup(credential=signed("crm_lookup", customer_id="C3"), customer_id="C3")
    assert full.value.decision.code == "job_full"
    with pytest.raises(Refused) as asked:
        deploy(credential=signed("deploy", env="prod"), env="prod")
    assert asked.value.decision.code == "job_ask"
    request = next(r for r in store.read()["requests"] if r["action"] == "deploy")
    approve_request(owner, store, request["n"], card)
    deploy(credential=signed("deploy", env="prod"), env="prod")
    family = rule("job.family", members=store.read()["members"])
    assert family["count"] >= 1
    store.stop()
    with pytest.raises(Refused) as stopped:
        run_tests(credential=signed("run_tests"))
    assert stopped.value.decision.code == "job_stopped"
    assert ran == ["run_tests", "C1", "C2", "prod"]
    assert no_network == [], no_network


def test_the_shut_network_is_really_shut(no_network):
    # The fixture itself: a try to reach out is seen and fails.
    with pytest.raises(OSError):
        socket.create_connection(("example.com", 443))
    with pytest.raises(OSError):
        socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    assert len(no_network) == 2
    no_network.clear()
