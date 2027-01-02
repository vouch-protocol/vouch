"""One stop reaches every guard, and one yes is used once, across servers.

The owner's signed stop goes to the vitals counter (``POST /stop``); every
guard refuses the card's calls from its next count on. An ask-first call
files its request at the counter; the owner reads it with an owner-signed
read and keeps a signed yes there (``POST /approve``), used once at
whichever guard the call comes to.
"""

from __future__ import annotations

import copy
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, List, Tuple

import pytest

pytest.importorskip("fastapi", reason="fastapi not installed")
pytest.importorskip("uvicorn", reason="uvicorn not installed")

from test_vitals_count import (  # noqa: E402
    BODY,
    TARGET,
    Job,
    check,
    counted,
    free_port,
    post,
    serving,
)
from vouch import AgentIdentity  # noqa: E402
from vouch.job import MemoryJobStore, approve_request, sign_approval, sign_stop  # noqa: E402
from vouch.job._rules import issue_card  # noqa: E402
from vouch.job.vitals import VitalsJobStore  # noqa: E402


def owner_store(job: Job, url: str) -> VitalsJobStore:
    """The owner's handle on the counter: the same store a guard has."""
    return VitalsJobStore(url, vitals=job.vitals.did, store_id=job.store.store_id)


# ---------------------------------------------------------------------------
# One stop
# ---------------------------------------------------------------------------


def test_a_stop_during_load_refuses_the_next_call_at_every_guard():
    job = Job()
    with serving(job.app) as url:
        guards = [job.guard(url) for _ in range(3)]
        stopped_at: List[float] = []
        results: List[Tuple[int, float, Any]] = []
        lock = threading.Lock()
        # The stop goes out once calls are going through, however slow the
        # machine is to start them.
        going = threading.Event()

        def one(n: int) -> None:
            guard = guards[n % 3]
            action, args = [("run_tests", {}), ("crm_lookup", {"customer_id": f"C{n % 15}"})][n % 2]
            credential = job.sign(action, **args)
            started = time.monotonic()
            decision = check(guard, credential, action, **args)
            with lock:
                results.append((n % 3, started, decision))
            if decision.allowed:
                going.set()

        def stopper() -> None:
            assert going.wait(60), "no call went through before the stop"
            time.sleep(0.3)
            owner_store(job, url).stop(sign_stop(job.owner, job.card), job.card)
            stopped_at.append(time.monotonic())

        thread = threading.Thread(target=stopper)
        thread.start()
        with ThreadPoolExecutor(max_workers=9) as pool:
            list(pool.map(one, range(240)))
        thread.join()
        assert stopped_at, "the stop did not go through"
        after = [r for r in results if r[1] > stopped_at[0]]
        before = [r for r in results if r[1] <= stopped_at[0]]
        # Calls started after the stop came back are refused, at all three.
        assert after and {g for g, _, _ in after} == {0, 1, 2}
        assert all(d.code == "job_stopped" for _, _, d in after), [
            d for _, _, d in after if d.code != "job_stopped"
        ][:3]
        assert any(d.allowed for _, _, d in before)
        # The last look says no too.
        assert not owner_store(job, url).still_allowed(job.sign("run_tests"))


def test_still_allowed_says_yes_until_the_stop():
    job = Job()
    with serving(job.app) as url:
        store = owner_store(job, url)
        credential = job.sign("deploy", env="prod")
        assert store.still_allowed(credential)
        store.stop(sign_stop(job.owner, job.card), job.card)
        assert not store.still_allowed(credential)
    # A counter that cannot be reached is a no.
    gone = VitalsJobStore(
        f"http://127.0.0.1:{free_port()}", vitals=job.vitals.did, store_id=job.store.store_id
    )
    assert not gone.still_allowed(credential)


class _Held(VitalsJobStore):
    """A guard's store that holds each call once its count has passed."""

    def __init__(self, *args: Any, barrier: Any, release: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.barrier, self.release = barrier, release

    def count(self, *args: Any, **kwargs: Any) -> Any:
        said = super().count(*args, **kwargs)
        if said.get("answer") == "allowed":
            self.barrier.wait()
            self.release.wait(30)
        return said


def _held_guard(job: Job, url: str, barrier: Any, release: Any) -> Any:
    from vouch import Guard
    from vouch.policy import Rules
    from vouch.replay import MemoryReplayStore

    rules = Rules(target=TARGET, roots=[job.owner.did])
    for action in ("run_tests", "crm_lookup", "deploy"):
        rules = rules.allow(action, resource="job:*/*")
    store = _Held(
        url,
        vitals=job.vitals.did,
        store_id=job.store.store_id,
        barrier=barrier,
        release=release,
    )
    return Guard(rules, job_store=store, replay_store=MemoryReplayStore(), audit=False)


def test_a_stop_between_the_count_and_the_tool_run_refuses_at_both_guards():
    job = Job()
    barrier, release = threading.Barrier(3, timeout=30), threading.Event()
    with serving(job.app) as url:
        a, b = _held_guard(job, url, barrier, release), _held_guard(job, url, barrier, release)
        calls = [
            (a, job.sign("crm_lookup", customer_id="C1"), "crm_lookup", {"customer_id": "C1"}),
            (b, job.sign("run_tests"), "run_tests", {}),
        ]
        with ThreadPoolExecutor(max_workers=2) as pool:
            running = [pool.submit(check, g, c, action, **args) for g, c, action, args in calls]
            barrier.wait()  # both counts passed
            owner_store(job, url).stop(sign_stop(job.owner, job.card), job.card)
            release.set()
            decisions = [r.result() for r in running]
    assert [d.code for d in decisions] == ["job_stopped", "job_stopped"]
    assert "the owner stopped this job" in str(decisions[0].detail)
    # The count passed: the slot stays used, so the limit is never passed.
    assert counted(job) == 1


def test_a_counter_gone_at_the_last_look_refuses_after_the_count_passed(monkeypatch):
    job = Job()
    with serving(job.app) as url:
        guard = job.guard(url)
        store = guard._job_store
        monkeypatch.setattr(store, "last_look", lambda credential, now=None: "unavailable")
        refused = check(guard, job.sign("deploy", env="prod"), "deploy", env="prod")
        assert refused.code == "job_ask"  # an ask is refused at the count, before any look
        free = check(guard, job.sign("run_tests"), "run_tests")
        limited = check(
            guard, job.sign("crm_lookup", customer_id="C2"), "crm_lookup", customer_id="C2"
        )
    assert free.code == limited.code == "job_store_unavailable"
    assert "right before the tool was to run" in str(free.detail)
    assert counted(job) == 1


def test_the_last_look_happens_once_for_each_counted_call(monkeypatch):
    job = Job()
    looks: List[str] = []
    with serving(job.app) as url:
        guard = job.guard(url)
        store = guard._job_store
        real = store.last_look
        monkeypatch.setattr(
            store,
            "last_look",
            lambda credential, now=None: looks.append("x") or real(credential, now),
        )
        assert check(guard, job.sign("run_tests"), "run_tests").allowed
        assert check(
            guard, job.sign("crm_lookup", customer_id="C3"), "crm_lookup", customer_id="C3"
        ).allowed
        assert check(guard, job.sign("deploy", env="prod"), "deploy", env="prod").code == "job_ask"
    assert looks == ["x", "x"]


def test_a_stop_for_another_card_changes_nothing():
    job = Job()
    other = issue_card(job.owner, job.lead.did, BODY, store_id=job.store.store_id, target=TARGET)
    with serving(job.app) as url:
        guard = job.guard(url)
        owner_store(job, url).stop(sign_stop(job.owner, other), other)
        allowed = check(
            guard, job.sign("crm_lookup", customer_id="C1"), "crm_lookup", customer_id="C1"
        )
        free = check(guard, job.sign("run_tests"), "run_tests")
        on_other = check(guard, job.sign("run_tests", card=other), "run_tests")
    assert allowed.allowed and free.allowed
    assert on_other.code == "job_stopped"


def test_a_forged_or_replayed_stop_stops_nothing_more():
    job = Job()
    stranger = AgentIdentity(persist=False)
    with serving(job.app) as url:
        store = owner_store(job, url)
        guard = job.guard(url)
        # Signed by someone else for the owner's card.
        forged = sign_stop(
            stranger,
            issue_card(stranger, job.lead.did, BODY, store_id=job.store.store_id, target=TARGET),
        )
        with pytest.raises(ValueError):
            store.stop(forged, job.card)
        # The owner's stop with its words changed.
        changed = copy.deepcopy(sign_stop(job.owner, job.card))
        changed["validUntil"] = "2099-01-01T00:00:00Z"
        with pytest.raises(ValueError, match="stop_does_not_check_out"):
            store.stop(changed, job.card)
        # An unsigned stop is never sent.
        with pytest.raises(ValueError, match="signed stop"):
            store.stop()
        # A stranger's own card is not one this counter counts for.
        theirs = issue_card(
            stranger, job.lead.did, BODY, store_id=job.store.store_id, target=TARGET
        )
        status, reply = post(
            url, {"stop": sign_stop(stranger, theirs), "card": theirs}, path="/stop"
        )
        assert status == 403 and reply["reasons"] == ["owner_not_trusted"]
        assert check(guard, job.sign("run_tests"), "run_tests").allowed
        # The owner's stop sent twice: the same card stays stopped, no other.
        stop = sign_stop(job.owner, job.card)
        other = issue_card(
            job.owner, job.lead.did, BODY, store_id=job.store.store_id, target=TARGET
        )
        store.stop(stop, job.card)
        store.stop(stop, job.card)
        assert check(guard, job.sign("run_tests"), "run_tests").code == "job_stopped"
        assert check(guard, job.sign("run_tests", card=other), "run_tests").allowed


def test_after_a_stop_no_request_can_be_approved():
    job = Job()
    with serving(job.app) as url:
        guard = job.guard(url)
        store = owner_store(job, url)
        assert check(guard, job.sign("deploy", env="prod"), "deploy", env="prod").code == "job_ask"
        (request,) = store.requests_as(job.owner, job.card)
        store.stop(sign_stop(job.owner, job.card), job.card)
        with pytest.raises(ValueError, match="stopped"):
            store.approve(request["n"], sign_approval(job.owner, job.card, request), job.card)


# ---------------------------------------------------------------------------
# One yes, used once
# ---------------------------------------------------------------------------


def test_a_yes_is_used_once_across_two_servers():
    job = Job()
    with serving(job.app) as url:
        a, b = job.guard(url), job.guard(url)
        asked = check(a, job.sign("deploy", env="prod"), "deploy", env="prod")
        assert asked.code == "job_ask" and "Request 1 is waiting" in str(asked.detail)
        store = owner_store(job, url)
        approve_request(job.owner, store, 1, job.card)
        # Used at guard B, a server the request was never filed at.
        credential = job.sign("deploy", env="prod")
        assert check(b, credential, "deploy", env="prod").allowed
        # The same yes again, at A and at B: a new request each time.
        again_a = check(a, job.sign("deploy", env="prod"), "deploy", env="prod")
        same_at_a = check(a, credential, "deploy", env="prod")
        assert again_a.code == "job_ask" and "Request 2" in str(again_a.detail)
        assert same_at_a.code == "job_already_used"
        # Keeping the used yes again is refused.
        (first,) = store.requests_as(job.owner, job.card, 1)
        assert first["used"] is True
        with pytest.raises(ValueError):
            store.approve(1, sign_approval(job.owner, job.card, first), job.card)


def test_a_yes_for_another_card_or_by_another_key_is_no_yes():
    job = Job()
    other = issue_card(job.owner, job.lead.did, BODY, store_id=job.store.store_id, target=TARGET)
    stranger = AgentIdentity(persist=False)
    with serving(job.app) as url:
        guard = job.guard(url)
        store = owner_store(job, url)
        check(guard, job.sign("deploy", env="prod"), "deploy", env="prod")
        check(guard, job.sign("deploy", card=other, env="prod"), "deploy", env="prod")
        mine = {r["cardDigest"]: r for r in store.requests_as(job.owner, job.card)}
        theirs = store.requests_as(job.owner, other)
        assert len(mine) == 1 and len(theirs) == 1
        (request,) = mine.values()
        # The yes to the other card's request, offered for this one.
        yes_other = sign_approval(job.owner, other, theirs[0])
        with pytest.raises(ValueError):
            store.approve(request["n"], yes_other, job.card)
        # A yes signed by a key that is not the owner's.
        with pytest.raises(ValueError):
            sign_approval(stranger, job.card, request)
        forged = sign_approval(job.owner, job.card, request)
        forged["issuer"] = stranger.did
        with pytest.raises(ValueError):
            store.approve(request["n"], forged, job.card)
        # Nothing ran: no yes was kept.
        assert check(guard, job.sign("deploy", env="prod"), "deploy", env="prod").code == "job_ask"


def test_requests_are_shown_to_the_owner_only():
    job = Job()
    with serving(job.app) as url:
        check(job.guard(url), job.sign("deploy", env="prod"), "deploy", env="prod")
        store = owner_store(job, url)
        with pytest.raises(ValueError, match="not_the_owners_read"):
            store.requests_as(job.lead, job.card)
        assert len(store.requests_as(job.owner, job.card)) == 1
        # An owner's read is used once.
        read = job.owner._signer.sign(
            action="read_job_requests",
            target=job.vitals.did,
            resource=f"requests/{job.card_id}",
            valid_seconds=60,
        )
        assert post(url, {"card": job.card, "read": read}, path="/requests")[0] == 200
        assert post(url, {"card": job.card, "read": read}, path="/requests")[0] == 403


def test_with_the_counter_down_a_yes_in_hand_is_still_refused():
    job = Job()
    with serving(job.app) as url:
        guard = job.guard(url)
        check(guard, job.sign("deploy", env="prod"), "deploy", env="prod")
        approve_request(job.owner, owner_store(job, url), 1, job.card)
    down = check(guard, job.sign("deploy", env="prod"), "deploy", env="prod")
    assert down.code == "job_store_unavailable"
    assert counted(job) == 0


def test_silence_is_never_a_yes():
    job = Job()
    with serving(job.app) as url:
        guard = job.guard(url)
        for _ in range(3):
            refused = check(guard, job.sign("deploy", env="prod"), "deploy", env="prod")
            assert refused.code == "job_ask"
    assert all(not r["approved"] for r in job.store.read()["requests"])


def test_a_memory_store_owner_still_approves_through_read():
    # approve_request keeps working with a store on this computer.
    job = Job()
    store = MemoryJobStore()
    card = issue_card(job.owner, job.lead.did, BODY, store_id=store.store_id, target=TARGET)
    assert store.read()["requests"] == []
    with pytest.raises(ValueError, match="no request 1"):
        approve_request(job.owner, store, 1, card)


# ---------------------------------------------------------------------------
# The owner's commands
# ---------------------------------------------------------------------------


@pytest.fixture
def owner_home(tmp_path, monkeypatch):
    """An owner saved with a passphrase in a HOME of its own."""
    import json

    from vouch import cli
    from vouch.cli import _job
    from vouch.keys import KeyManager
    from vouch.signer import Signer

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("VOUCH_DIR", str(tmp_path / ".vouch"))
    keys = str(tmp_path / ".vouch" / "keys")
    real_init = KeyManager.__init__
    monkeypatch.setattr(KeyManager, "__init__", lambda self, key_dir=keys: real_init(self, keys))
    for name in ("VOUCH_KEY", "VOUCH_DID", "VOUCH_GRANT", "VOUCH_POLICY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("VOUCH_VAULT", "none")
    monkeypatch.setenv("VOUCH_KEY_PASSPHRASE", "pass phrase one")
    monkeypatch.chdir(tmp_path)
    assert cli.main(["init", "--yes"]) == 0
    monkeypatch.delenv("VOUCH_KEY_PASSPHRASE")
    monkeypatch.setattr(_job, "_can_fence", lambda: False)
    monkeypatch.setattr(_job.getpass, "getpass", lambda prompt="": "pass phrase one")
    did = KeyManager().list_identities()[0]["did"]
    owner = Signer.from_keypair(KeyManager().load_identity(did, "pass phrase one"))
    job = Job(owner=owner)
    card_path = tmp_path / "card.json"
    card_path.write_text(json.dumps(job.card))
    return job, str(card_path)


def test_the_owner_approves_and_stops_at_the_vitals_from_the_command_line(
    owner_home, monkeypatch, capsys
):
    from vouch import cli

    job, card_path = owner_home
    with serving(job.app) as url:
        a, b = job.guard(url), job.guard(url)
        assert check(a, job.sign("deploy", env="prod"), "deploy", env="prod").code == "job_ask"
        # Without the card, the command says what to add.
        with pytest.raises(SystemExit, match="--card"):
            cli.main(["job", "approve", "1", "--vitals", url, "--unlocked-owner-key"])
        monkeypatch.setattr("builtins.input", lambda _prompt="": "y")
        pinned = ["--vitals-did", job.vitals.did, "--no-require-post-quantum"]
        # Without the vitals service's DID, the command says how to give it.
        with pytest.raises(SystemExit, match="--vitals-did"):
            cli.main(["job", "approve", "1", "--vitals", url, "--card", card_path])
        assert cli.main(["job", "approve", "1", "--vitals", url, "--card", card_path, *pinned]) == 0
        out = capsys.readouterr().out
        assert '"env": "prod"' in out and "Approved request 1, once" in out
        assert check(b, job.sign("deploy", env="prod"), "deploy", env="prod").allowed
        with pytest.raises(SystemExit, match="no open request 1"):
            cli.main(["job", "approve", "1", "--vitals", url, "--card", card_path, *pinned])
        assert check(a, job.sign("run_tests"), "run_tests").allowed
        with pytest.raises(SystemExit) as no_did:
            cli.main(["revoke", card_path, "--vitals", url])
        assert f"Run: vouch revoke {card_path} --vitals {url} --vitals-did" in str(no_did.value)
        assert cli.main(["revoke", card_path, "--vitals", url, *pinned]) == 0
        assert "every server that counts there refuses" in capsys.readouterr().out
        assert check(a, job.sign("run_tests"), "run_tests").code == "job_stopped"
        assert check(b, job.sign("run_tests"), "run_tests").code == "job_stopped"
    assert cli.main(["revoke", "--vitals", "http://127.0.0.1:1"]) == 1


def test_a_yes_with_no_answer_in_time_says_how_to_check_it(owner_home, monkeypatch, capsys):
    """The vitals service keeps the yes, then answers too late: the command
    says the yes may have been kept, and the check is the inbox, which lists
    a request only while it still waits for a yes."""
    import time

    from vouch import cli
    from vouch.job import vitals as vitals_client

    job, card_path = owner_home
    real = job.counter.answer

    def late(name, body):
        said = real(name, body)
        if name == "approve":
            time.sleep(1.5)
        return said

    monkeypatch.setattr(job.counter, "answer", late)
    monkeypatch.setattr("builtins.input", lambda _prompt="": "y")
    with serving(job.app) as url:
        assert check(job.guard(url), job.sign("deploy", env="prod"), "deploy", env="prod").code == (
            "job_ask"
        )
        # The command's wait, cut short so the test need not wait 30 seconds.
        monkeypatch.setattr(vitals_client, "MOST_TIMEOUT", 1.0)
        # The vitals service here signs with Ed25519 alone (tests/_classical.py):
        # the opt-out is given, and the check it prints carries it too.
        pinned = ["--vitals-did", job.vitals.did, "--no-require-post-quantum"]
        with pytest.raises(SystemExit) as said:
            cli.main(["job", "approve", "1", "--vitals", url, "--card", card_path, *pinned])
        words = str(said.value)
        assert "The yes is NOT confirmed" in words
        assert "the change may have been made there" in words
        inbox = (
            f"vouch job inbox --vitals {url} --card {card_path} --vitals-did {job.vitals.did}"
            " --no-require-post-quantum"
        )
        assert words.endswith(f"Check again with: {inbox}")
        # It was kept: the inbox no longer lists request 1.
        time.sleep(0.6)
        monkeypatch.setattr(vitals_client, "MOST_TIMEOUT", 30.0)
        capsys.readouterr()
        assert cli.main(["job", "inbox", "--vitals", url, "--card", card_path, *pinned]) == 0
        assert "Nothing waits for you" in capsys.readouterr().out


def test_a_long_list_of_requests_still_reads(monkeypatch):
    import vouch.servers.vitals.count as count

    monkeypatch.setattr(count, "MAX_LISTED", 3)
    job = Job()
    with serving(job.app) as url:
        guard = job.guard(url)
        for n in range(5):
            check(guard, job.sign("deploy", env=f"e{n}"), "deploy", env=f"e{n}")
        store = owner_store(job, url)
        # Five asks on one card line by one agent: one entry, with its count.
        (listed,) = store.requests_as(job.owner, job.card)
        assert listed["n"] == 1
        assert [(a["count"], a["n"]) for a in listed["agents"]] == [(5, 1)]
        # Each request still reads, and is approved, alone by its number.
        assert [store.requests_as(job.owner, job.card, n)[0]["n"] for n in range(1, 6)] == [
            1,
            2,
            3,
            4,
            5,
        ]
        (first,) = store.requests_as(job.owner, job.card, 1)
        assert first["arguments"] == {"env": "e0"}
        approve_request(job.owner, store, 1, job.card)
        assert check(guard, job.sign("deploy", env="e0"), "deploy", env="e0").allowed


# ---------------------------------------------------------------------------
# The MCP signer's path: signed by the signer, run behind a guard
# ---------------------------------------------------------------------------

from test_mcp_signer_job import server  # noqa: E402,F401 - the MCP signer fixture


def test_a_call_the_mcp_signer_signed_never_runs_when_the_stop_lands_after_its_count(
    server,  # noqa: F811
):
    import json

    from vouch.guard import Refused, require

    job = Job()
    server._amend_policy(trust={"roots": [job.owner.did]})
    card = issue_card(job.owner, server.did, BODY, store_id=job.store.store_id, target=TARGET)
    barrier, release = threading.Barrier(2, timeout=30), threading.Event()
    ran: List[str] = []
    with serving(job.app) as url:
        guard = _held_guard(job, url, barrier, release)

        @require(guard)
        def crm_lookup(customer_id: str) -> str:
            ran.append(customer_id)
            return customer_id

        signed = json.loads(
            server.sign(
                action="crm_lookup",
                target=TARGET,
                parent=json.dumps(card),
                arguments=json.dumps({"customer_id": "C1"}),
            )
        )
        with ThreadPoolExecutor(max_workers=1) as pool:
            running = pool.submit(crm_lookup, credential=signed, customer_id="C1")
            barrier.wait()  # counted at the vitals service
            owner_store(job, url).stop(sign_stop(job.owner, card), card)
            release.set()
            with pytest.raises(Refused) as caught:
                running.result()
    assert caught.value.decision.code == "job_stopped"
    assert ran == []
    assert counted(job) == 1
