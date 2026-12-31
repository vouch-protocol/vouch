"""One family limit: 100 helpers, 1 to 10 deep, all calling at once against
one line of ``max: 20``. Exactly 20 are allowed and 80 are full, with no
"busy" and no "unavailable", on a memory store with 100 threads, on a file
store with 100 threads, and on a file store with 100 processes.
"""

from __future__ import annotations

import multiprocessing
import os
import sys
import threading
import time
from multiprocessing import forkserver
from typing import Any, Dict, List, Tuple

import pytest

from vouch import AgentIdentity, Call, Guard
from vouch.delegation.grants import grant_chain
from vouch.job import FileJobStore, MemoryJobStore
from vouch.job._rules import call_resource, issue_card, rule
from vouch.policy import Rules

TARGET = "acme-dev"
BODY = {
    "title": "Look up customers",
    "endsIn": 3600,
    "lines": [{"action": "crm_lookup", "different": "customer_id", "max": 20}],
}


@pytest.fixture(autouse=True)
def _own_home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("VOUCH_DIR", str(tmp_path / ".vouch"))
    monkeypatch.delenv("VOUCH_GRANT", raising=False)


def _family(store_id: str) -> Tuple[str, List[Tuple[Dict[str, Any], Dict[str, Any]]]]:
    """The owner's DID, and 100 signed calls: ten branches of helpers, each
    ten deep, every helper its own DID, every grant made with ``delegate``."""
    owner = AgentIdentity(persist=False)
    lead = AgentIdentity(persist=False)
    card = issue_card(owner, lead.did, BODY, store_id=store_id, target=TARGET)
    card_id = card["credentialSubject"]["intent"]["resource"].split(":", 1)[1]
    calls = []
    for branch in range(10):
        chain: Any = [card]
        parent = lead
        for depth in range(10):
            helper = AgentIdentity(persist=False)
            grant = parent.delegate(to=helper.did, action=["crm_lookup"], parent_credential=chain)
            chain = grant_chain(chain, grant)
            arguments = {"customer_id": f"cust-{branch}-{depth}"}
            credential = helper.sign(
                action="crm_lookup",
                target=TARGET,
                resource=call_resource(card_id, arguments),
                parent_credential=chain,
            )
            calls.append((credential, arguments))
            parent = helper
    return owner.did, calls


def _guard(owner_did: str, store: Any) -> Guard:
    rules = Rules(target=TARGET, roots=[owner_did]).allow("crm_lookup", resource="job:*/*")
    # No audit trail: these time the counting, and a trail shared with every
    # other test here is read from its start by each process.
    return Guard(rules, job_store=store, audit=False)


def _decide(guard: Guard, credential: Dict[str, Any], arguments: Dict[str, Any]) -> Any:
    resource = credential["credentialSubject"]["intent"]["resource"]
    return guard.check(credential, Call("crm_lookup", resource, arguments=arguments))


def _tally(results: List[Tuple[Any, float]], what: str) -> None:
    allowed = sum(1 for d, _ in results if d.allowed)
    full = sum(1 for d, _ in results if d.code == "job_full")
    other = [(d.reason, d.detail) for d, _ in results if not d.allowed and d.code != "job_full"]
    times = sorted(t for _, t in results)
    p50, p99 = times[len(times) // 2], times[len(times) * 99 // 100]
    print(
        f"{what}: allowed {allowed}, full {full}, p50 {p50 * 1000:.1f} ms, p99 {p99 * 1000:.1f} ms"
    )
    assert other == []
    assert (allowed, full) == (20, 80)


def _threads(guards: List[Guard], calls: List[Tuple[Dict[str, Any], Dict[str, Any]]]) -> List:
    barrier = threading.Barrier(len(calls))
    results: List[Tuple[Any, float]] = [None] * len(calls)  # type: ignore[list-item]

    def run(i: int) -> None:
        credential, arguments = calls[i]
        barrier.wait()
        started = time.perf_counter()
        decision = _decide(guards[i % len(guards)], credential, arguments)
        results[i] = (decision, time.perf_counter() - started)

    workers = [threading.Thread(target=run, args=(i,)) for i in range(len(calls))]
    for w in workers:
        w.start()
    for w in workers:
        w.join()
    return results


def test_a_hundred_helpers_on_a_memory_store():
    store = MemoryJobStore()
    owner, calls = _family(store.store_id)
    _tally(_threads([_guard(owner, store)], calls), "memory store, 100 threads")
    assert store.read()["lines"][0]["n"] == 20


def test_a_hundred_helpers_on_a_file_store(tmp_path):
    store = FileJobStore(rule("job.newIds")["storeId"], folder=str(tmp_path / "s"), create=True)
    owner, calls = _family(store.store_id)
    # Four guards on the one folder, as four servers on one computer.
    guards = [_guard(owner, FileJobStore(store.store_id, folder=store.folder)) for _ in range(4)]
    _tally(_threads(guards, calls), "file store, 100 threads")
    assert store.read()["lines"][0]["n"] == 20


def _one_process(args: Tuple[Any, ...]) -> Tuple[bool, Any, Any, float, float]:
    owner, store_id, folder, home, credential, arguments, barrier = args
    # A process of its own: this test's home folder, and the same
    # Ed25519-alone defaults as this test.
    import _classical

    os.environ["HOME"], os.environ["VOUCH_DIR"] = home, os.path.join(home, ".vouch")
    _classical.apply_here()
    guard = _guard(owner, FileJobStore(store_id, folder=folder))
    # The CPU this process used to get ready, from its start.
    ready = time.process_time()
    barrier.wait()
    started = time.perf_counter()
    decision = _decide(guard, credential, arguments)
    return decision.allowed, decision.code, decision.detail, time.perf_counter() - started, ready


def _process_main(args: Tuple[Any, ...], out: Any) -> None:
    out.put(_one_process(args))


class _Seen:
    def __init__(self, allowed: bool, code: Any, detail: Any) -> None:
        self.allowed, self.code, self.detail, self.reason = allowed, code, detail, code


def _processes() -> Any:
    """Where the processes come from: copies (forks) of one process that
    loaded this module and everything a process here uses, once
    (``forkserver``). Where the system has no forkserver, fresh
    interpreters (``spawn``).

    With ``spawn``, each of 100 processes starts a new interpreter and loads
    everything again, about 2 seconds of CPU each. On a 4-CPU CI runner that
    keeps every CPU busy for about a minute, and the tests running beside
    this one stall for seconds at a time. One of them, the swarm story,
    runs a vitals counter: it could not answer a guard within the guard's
    two tries of 2 seconds, and the guard refused the call, as it should.
    These tests are about many processes counting on one folder at once,
    and a fork is a process of its own."""
    if "forkserver" not in multiprocessing.get_all_start_methods():
        return multiprocessing.get_context("spawn")
    import _classical

    context = multiprocessing.get_context("forkserver")
    # This module, and every module whose defaults a process turns off.
    loaded = sorted({module for module, _, _ in _classical.DEFAULTS})
    context.set_forkserver_preload([__name__, "_classical", *loaded])
    # Before Python 3.12 the process that is copied does not get this one's
    # sys.path, and skips without a word what it cannot find: this module and
    # _classical. It reads PYTHONPATH when it starts, so they go there.
    before = os.environ.get("PYTHONPATH")
    os.environ["PYTHONPATH"] = os.pathsep.join([p for p in sys.path if p])
    try:
        forkserver.ensure_running()
    finally:
        if before is None:
            del os.environ["PYTHONPATH"]
        else:
            os.environ["PYTHONPATH"] = before
    return context


def _in_processes(
    store: Any, owner: str, calls: List[Tuple[Dict[str, Any], Dict[str, Any]]], home: str
) -> List[Tuple[bool, Any, Any, float, float]]:
    """Each call made in a process of its own, all at once."""
    context = _processes()
    barrier = context.Barrier(len(calls))
    out = context.Queue()
    workers = [
        context.Process(
            target=_process_main,
            args=((owner, store.store_id, store.folder, home, cred, arguments, barrier), out),
        )
        for cred, arguments in calls
    ]
    for w in workers:
        w.start()
    results = [out.get(timeout=300) for _ in workers]
    for w in workers:
        w.join(timeout=60)
    return results


def test_a_process_here_gets_ready_without_loading_everything_again(tmp_path):
    """Each process starts with everything it uses loaded already, so getting
    ready takes it a few hundredths of a second of CPU. A fresh interpreter
    takes about 2 seconds, a hundred times over in the test below."""
    if "forkserver" not in multiprocessing.get_all_start_methods():
        pytest.skip("this system starts every process as a fresh interpreter")
    store = FileJobStore(rule("job.newIds")["storeId"], folder=str(tmp_path / "s"), create=True)
    owner, calls = _family(store.store_id)
    results = _in_processes(store, owner, calls[:4], str(tmp_path))
    assert [allowed for allowed, *_ in results] == [True] * 4
    ready = [r[4] for r in results]
    assert max(ready) < 0.5, ready


def test_a_hundred_helpers_in_a_hundred_processes_on_a_file_store(tmp_path):
    store = FileJobStore(rule("job.newIds")["storeId"], folder=str(tmp_path / "s"), create=True)
    owner, calls = _family(store.store_id)
    results = _in_processes(store, owner, calls, str(tmp_path))
    _tally([(_Seen(a, c, d), t) for a, c, d, t, _ in results], "file store, 100 processes")
    assert store.read()["lines"][0]["n"] == 20


def _lead_calls(
    store_id: str, body: Dict[str, Any], action: str, arguments: List[Dict[str, Any]]
) -> Tuple[str, List[Tuple[Dict[str, Any], Dict[str, Any]]]]:
    """The owner's DID, and one call by the lead for each set of arguments."""
    owner = AgentIdentity(persist=False)
    lead = AgentIdentity(persist=False)
    card = issue_card(owner, lead.did, body, store_id=store_id, target=TARGET)
    card_id = card["credentialSubject"]["intent"]["resource"].split(":", 1)[1]
    calls = []
    for args in arguments:
        credential = lead.sign(
            action=action,
            target=TARGET,
            resource=call_resource(card_id, args),
            parent_credential=[card],
        )
        calls.append((credential, args))
    return owner.did, calls


def _run_all(
    store: Any, owner: str, action: str, calls: List[Tuple[Dict[str, Any], Dict[str, Any]]]
) -> List[Any]:
    rules = Rules(target=TARGET, roots=[owner]).allow(action, resource="job:*/*")
    guard = Guard(rules, job_store=store)
    barrier = threading.Barrier(len(calls))
    out: List[Any] = [None] * len(calls)

    def run(i: int) -> None:
        credential, arguments = calls[i]
        barrier.wait()
        resource = credential["credentialSubject"]["intent"]["resource"]
        out[i] = guard.check(credential, Call(action, resource, arguments=arguments))

    workers = [threading.Thread(target=run, args=(i,)) for i in range(len(calls))]
    for w in workers:
        w.start()
    for w in workers:
        w.join()
    assert [d.code for d in out if not d.allowed and d.code != "job_full"] == []
    return out


def _stores(tmp_path: Any) -> List[Any]:
    file_store = FileJobStore(
        rule("job.newIds")["storeId"], folder=str(tmp_path / "s"), create=True
    )
    return [MemoryJobStore(), file_store]


def test_fifty_calls_for_one_customer_at_once_take_one_slot(tmp_path):
    for store in _stores(tmp_path):
        owner, calls = _lead_calls(store.store_id, BODY, "crm_lookup", [{"customer_id": "C1"}] * 50)
        decided = _run_all(store, owner, "crm_lookup", calls)
        assert all(d.allowed for d in decided), type(store).__name__
        assert [line["n"] for line in store.read()["lines"]] == [1]


def test_a_calls_line_and_a_total_line_hold_under_a_hundred_at_once(tmp_path):
    calls_body = {
        "title": "Send updates",
        "endsIn": 3600,
        "lines": [{"action": "send_update", "max": 20}],
    }
    total_body = {
        "title": "Pay invoices",
        "endsIn": 3600,
        "lines": [{"action": "pay", "total": {"argument": "cents", "max": 50000}}],
    }
    for store in _stores(tmp_path):
        owner, calls = _lead_calls(
            store.store_id, calls_body, "send_update", [{"n": i} for i in range(100)]
        )
        decided = _run_all(store, owner, "send_update", calls)
        assert sum(d.allowed for d in decided) == 20
    for store in _stores(tmp_path / "t"):
        owner, calls = _lead_calls(
            store.store_id, total_body, "pay", [{"cents": 2500, "n": i} for i in range(100)]
        )
        decided = _run_all(store, owner, "pay", calls)
        assert sum(d.allowed for d in decided) == 20
        assert [line["total"] for line in store.read()["lines"]] == [50000]


def test_one_call_that_takes_two_lines_at_once_counts_on_both(tmp_path):
    body = {
        "title": "Look up customers",
        "endsIn": 3600,
        "lines": [
            {"action": "crm_lookup", "different": "customer_id", "max": 20},
            {"action": "crm_lookup", "max": 30},
        ],
    }
    for store in _stores(tmp_path):
        owner, calls = _lead_calls(
            store.store_id, body, "crm_lookup", [{"customer_id": f"C{i}"} for i in range(100)]
        )
        decided = _run_all(store, owner, "crm_lookup", calls)
        assert sum(d.allowed for d in decided) == 20
        assert sorted(line["n"] for line in store.read()["lines"]) == [20, 20]
