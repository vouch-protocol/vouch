"""Round 3: the fetch budget also bounds status lists, the FastAPI gate does
not block the event loop, and an identity chain's action is used once."""

import asyncio
import json
import threading
import time

import pytest

import vouch
from vouch.net import fetch as status_list_fetcher
from vouch.agent import AgentIdentity
from vouch.signer import Signer
from vouch.status.list import StatusList, build_status_list_entry

INTENT = {"action": "read", "target": "t", "resource": "https://r.example/x"}


def _signer():
    agent = AgentIdentity(persist=False)
    return Signer(private_key=agent._keypair.private_key_jwk, did=agent.did)


@pytest.fixture
def slow_lists(monkeypatch):
    """Status lists served after a delay, through the shared fetcher."""
    fetcher = status_list_fetcher.default_fetcher()
    bodies = {}
    seen = []

    def slow(url, timeout, max_bytes):
        seen.append(timeout)
        time.sleep(min(0.4, timeout))
        if timeout < 0.4:
            raise TimeoutError("too slow")
        return bodies[url]

    monkeypatch.setattr(fetcher, "transport", slow)
    fetcher.invalidate()
    yield bodies, seen
    fetcher.invalidate()


def test_the_fetch_budget_also_bounds_status_list_fetches(slow_lists):
    bodies, seen = slow_lists
    signer = _signer()
    urls = [f"https://lists.example/{i}" for i in range(6)]
    for url in urls:
        bodies[url] = json.dumps(signer.sign_status_list(StatusList(status_list_id=url))).encode()
    entries = [build_status_list_entry(status_list_credential=u, status_list_index=5) for u in urls]
    cred = signer.sign(intent=INTENT, credential_status=entries)

    started = time.monotonic()
    outcome = vouch.verify(
        cred, trusted_root=[signer.did], replay_store=False, fetch_budget_seconds=1.0
    )
    elapsed = time.monotonic() - started
    assert outcome[0] is False and outcome.reason == "status_unavailable"
    assert elapsed < 1.8, "the six fetches were not cut off at the budget"
    assert all(t <= 1.0 for t in seen), "each fetch got at most the time left"

    status_list_fetcher.default_fetcher().invalidate()
    assert (
        vouch.verify(cred, trusted_root=[signer.did], replay_store=False, fetch_budget_seconds=20)[
            0
        ]
        is True
    )


def test_the_fastapi_route_guard_runs_verification_off_the_event_loop(monkeypatch):
    pytest.importorskip("fastapi")
    from _guard_kit import guard
    from fastapi import HTTPException
    from starlette.requests import Request

    from vouch.guard import Decision
    from vouch.guard.fastapi import RouteGuard

    loop_thread = []
    check_thread = []
    g = guard({"allowAnyIssuer": True})

    def slow_check(credential, call):
        check_thread.append(threading.current_thread())
        time.sleep(0.3)
        return Decision(False, "credential did not verify")

    monkeypatch.setattr(g, "check", slow_check)
    dependency = RouteGuard(g)(action="x", resource="r")
    scope = {
        "type": "http",
        "method": "GET",
        "path": "/x",
        "headers": [(b"vouch-credential", b"{}")],
        "query_string": b"",
        "server": ("t", 80),
        "scheme": "http",
    }

    async def main():
        loop_thread.append(threading.current_thread())
        ticks = 0

        async def ticker():
            nonlocal ticks
            for _ in range(5):
                await asyncio.sleep(0.04)
                ticks += 1

        tick = asyncio.ensure_future(ticker())
        with pytest.raises(HTTPException):
            await dependency(Request(scope))
        await tick
        return ticks

    ticks = asyncio.run(main())
    assert ticks == 5, "the event loop kept running while the guard verified"
    assert check_thread and check_thread[0] is not loop_thread[0]


def test_an_identity_chain_action_is_accepted_once():
    from vouch.identity.root_of_trust import (
        build_agent_identity_credential,
        build_recognized_issuer,
        generate_did_key_identity,
        verify_identity_chain,
    )

    def make():
        return Signer.from_keypair(generate_did_key_identity())

    root, issuer, agent = make(), make(), make()
    recognition = build_recognized_issuer(root, issuer_did=issuer.did)
    identity = build_agent_identity_credential(
        issuer, subject_did=agent.did, attributes={"owner": "Acme"}
    )
    action = agent.sign(intent=INTENT)
    first = verify_identity_chain(
        identity, recognition, trusted_root=root.did, action_credential=action
    )
    assert first.ok is True
    again = verify_identity_chain(
        identity, recognition, trusted_root=root.did, action_credential=action
    )
    assert again.ok is False and again.reason == "this credential was already used"
    # Turned off, the same action can be checked again.
    for _ in range(2):
        assert verify_identity_chain(
            identity,
            recognition,
            trusted_root=root.did,
            action_credential=action,
            replay_store=False,
        ).ok
    # The identity itself is standing: a new action under it is fine.
    other = agent.sign(intent=INTENT)
    assert verify_identity_chain(
        identity, recognition, trusted_root=root.did, action_credential=other
    ).ok


@pytest.mark.parametrize("delegatee", [1, True, ["did:key:z6Mkx"], {"id": "x"}, ""])
def test_only_a_grant_with_a_delegatee_did_may_leave_target_out(delegatee):
    signer = _signer()
    with pytest.raises(ValueError, match="target"):
        signer.sign(intent={"action": "pay", "resource": "acct/1", "delegatee": delegatee})
    grant = signer.sign(intent={"action": "pay", "resource": "acct/1", "delegatee": _signer().did})
    assert "target" not in grant["credentialSubject"]["intent"]
