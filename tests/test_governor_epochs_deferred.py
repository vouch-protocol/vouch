"""The governor's cancel under a failing publisher: delay, loss, partition,
and tiers.

The four scenarios registered before the core run
(tests/test_grant_epochs_deferred.py), again with the governor's own pieces:
grants from ``issue_task_grant``, epochs from ``IssuingEpochs`` (publish
before issue), each tool a ``TaskGrantGuard`` whose use counter is wrapped so
every count it is asked for is seen. A call refused for its grant epoch must
not reach the counter.

Every scenario runs five workers and four post-cancel attempts per worker
per tool, and prints its counts (``pytest -s``).
"""

from __future__ import annotations

import itertools
from collections import Counter
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

import pytest

from vouch import Guard, Signer, delegate, generate_identity
from vouch import timefmt
from vouch.credential import build_live_pass, sign_live_pass
from vouch.delegation.grants import grant_digest
from vouch.profiles import governor as gv
from vouch.profiles.governor.uses import ReplayStoreUseCounter
from vouch.profiles.reasoning import LocalEscrow, evidence_anchor
from vouch.replay import MemoryReplayStore
from vouch.status.authority import authority_state_digest

TARGET = "tools"
OWNER_TEXT = "Email ana@example.com the Q3 summary, then delete /tmp/draft.txt."
WORKERS = 5
ATTEMPTS = 4  # post-cancel attempts per worker per tool
CALLS = 8  # each task grant's calls (rate.limit)
N = 0  # the epoch before the cancel

TOOLS = {
    "send_email": (
        {
            "to": {"source": "owner", "value": "ana@example.com"},
            "subject": {"source": "data", "type": "string", "minLength": 1, "maxLength": 40},
        },
        {"to": "ana@example.com", "subject": "Q3 summary"},
    ),
    "search": ({"q": {"source": "data", "type": "string"}}, {"q": "rent"}),
    "delete_file": (
        {"path": {"source": "owner", "oneOf": ["/tmp/draft.txt", "/tmp/old.txt"]}},
        {"path": "/tmp/draft.txt"},
    ),
}
MODE_TOOL = {
    "plain": "send_email",
    "epochs": "send_email",
    "source": "send_email",
    "sensitive": "search",
    "critical": "delete_file",
}
MODE_TIER = {
    "plain": "routine",
    "epochs": "routine",
    "source": "routine",
    "sensitive": "sensitive",
    "critical": "critical",
}


def _signer() -> Signer:
    return Signer.from_keypair(generate_identity())


_subjects = itertools.count()


class World:
    def __init__(self) -> None:
        self.owner, self.gov, self.vitals = _signer(), _signer(), _signer()
        self.escrow_signer = _signer()
        self.escrow = LocalEscrow(self.escrow_signer)
        self.workers = [_signer() for _ in range(WORKERS)]
        self.standing = delegate(
            action=sorted(TOOLS),
            target=TARGET,
            resource=gv.CALL_RESOURCE,
            to=self.gov.did,
            signer=self.owner,
            valid_seconds=86400,
        )

    def grants(self, worker: Signer, epoch: int) -> Dict[str, List[Dict[str, Any]]]:
        """One task, every tool, issued under ``epoch``."""
        tools = {t: {"arguments": rules, "calls": CALLS} for t, (rules, _) in TOOLS.items()}
        return gv.issue_task_grant(
            self.gov,
            self.standing,
            worker_did=worker.did,
            tools=tools,
            target=TARGET,
            worker_epoch=epoch,
        )

    def call(self, worker: Signer, chain, tool: str) -> Dict[str, Any]:
        args = dict(TOOLS[tool][1])
        if tool == "send_email":
            args["subject"] = f"Q3 summary {next(_subjects)}"
        anchors = [evidence_anchor("asked", gv.content_hash(OWNER_TEXT), evidence=OWNER_TEXT)]
        return gv.sign_governed_call(
            worker,
            chain,
            tool,
            args,
            target=TARGET,
            anchors=anchors,
            escrow=self.escrow if tool == "delete_file" else None,
        ).credential, args

    def live_pass(self, worker: Signer, state: Dict[str, Any]) -> Dict[str, Any]:
        recorded = {
            "digest": authority_state_digest(state),
            "epoch": state["credentialSubject"]["authorityEpoch"],
            "status": state["credentialSubject"]["status"],
            "issuer": state["issuer"],
            "valid_until": timefmt.parse_protocol_time(state["validUntil"]),
        }
        body = build_live_pass(
            subject_did=worker.did,
            vitals_dids=[self.vitals.did],
            decay_lambda=0.001,
            initial_trust=1.0,
            max_ttl_seconds=3600,
            scope=["agent_actions"],
            valid_seconds=300,
            authority=recorded,
        )
        return sign_live_pass(body, self.vitals)


class Counting:
    """The tool's use counter, wrapped: each count it is asked for is seen."""

    def __init__(self, inner: Any) -> None:
        self.inner = inner
        self.asked = 0

    def check_and_increment_sync(self, *args: Any, **kwargs: Any) -> Any:
        self.asked += 1
        return self.inner.check_and_increment_sync(*args, **kwargs)


class Tool:
    """One governed tool: its guard, its AuthorityEpochs, its use counter."""

    def __init__(self, world: World, name: str, mode: str) -> None:
        self.name, self.mode = name, mode
        self.tool = MODE_TOOL[mode]
        self.epochs = gv.AuthorityEpochs({world.gov.did: world.gov.get_public_key_multikey()})
        policy = gv.tool_policy(
            owner_did=world.owner.did,
            target=TARGET,
            tools={self.tool: MODE_TIER[mode]},
            vitals_dids=[world.vitals.did],
        )
        store = MemoryReplayStore()
        guard = Guard(
            policy,
            replay_store=store,
            escrow_key=world.escrow_signer.get_public_key_multikey(),
            authority_source=self.epochs if mode in ("source", "sensitive", "critical") else None,
        )
        self.counter = Counting(ReplayStoreUseCounter(store))
        options: Dict[str, Any] = {"use_counter": self.counter}
        if mode == "epochs":
            options["epochs"] = self.epochs
        self.guarded = gv.TaskGrantGuard(guard, governor_did=world.gov.did, **options)
        self.accepted = 0
        self.epoch_refusals_counted = 0  # epoch refusals that reached the counter
        self.per_grant: Counter = Counter()

    def take(self, state: Dict[str, Any]) -> Any:
        return self.epochs.publish(state)

    def check(self, credential, args, live_pass=None):
        before = self.counter.asked
        decision = self.guarded.check(credential, self.tool, args, live_pass=live_pass)
        if decision.allowed:
            self.accepted += 1
            parent = credential["credentialSubject"]["delegationChain"][-1]["parentCredential"]
            self.per_grant[grant_digest(parent)] += 1
        elif decision.detail == gv.DETAIL_GRANT_EPOCH and self.counter.asked != before:
            self.epoch_refusals_counted += 1
        return decision

    def within_bounds(self, credential, args, live_pass=None) -> bool:
        """Single use, inside the grant's window, and within its calls."""
        replay = self.check(credential, args, live_pass)
        chain = credential["credentialSubject"]["delegationChain"]
        until = timefmt.parse_protocol_time(chain[-1]["validUntil"])
        parent = chain[-1]["parentCredential"]
        return (
            not replay.allowed
            and replay.reason == "credential already used"
            and until > datetime.now(timezone.utc)
            and self.per_grant[grant_digest(parent)] <= CALLS
        )


class Network:
    """Delivers a state to every tool; ``down`` tools fail, ``late`` tools
    take it after ``in_flight`` runs. Keeps each worker's last state."""

    def __init__(self, tools: List[Tool]) -> None:
        self.tools = tools
        self.down: set = set()
        self.late: set = set()
        self.in_flight: Optional[Callable[[Dict[str, Any]], None]] = None
        self.last: Dict[str, Dict[str, Any]] = {}

    def publish(self, state: Dict[str, Any]) -> List[int]:
        self.last[state["credentialSubject"]["id"]] = state
        missed = []
        answers = []
        for tool in self.tools:
            if tool.name in self.down:
                missed.append(tool.name)
            elif tool.name not in self.late:
                answers.append(tool.take(state))
        if self.late:
            if self.in_flight is not None:
                self.in_flight(state)
            for tool in self.tools:
                if tool.name in self.late and tool.name not in self.down:
                    answers.append(tool.take(state))
        if missed:
            raise ConnectionError(f"not delivered to {sorted(missed)}")
        return answers


def _setup(modes: List[str]):
    world = World()
    tools = [Tool(world, f"{mode}{i}", mode) for i, mode in enumerate(modes)]
    network = Network(tools)
    issuing = gv.IssuingEpochs(world.gov, network.publish)
    for w in world.workers:
        issuing.start(w.did)
    old = {w.did: [world.grants(w, issuing.epoch(w.did)) for _ in range(2)] for w in world.workers}
    return world, tools, network, issuing, old


def _counts():
    return {"attempts": 0, "accepted": 0, "within_bounds": 0, "notes": set()}


def _attempts(world, tool, plans, counts, key, live_pass_for=None, workers=None):
    for worker in workers or world.workers:
        for i in range(ATTEMPTS):
            plan = plans[worker.did][i % len(plans[worker.did])]
            credential, args = world.call(worker, plan[tool.tool], tool.tool)
            live_pass = live_pass_for(worker) if live_pass_for else None
            decision = tool.check(credential, args, live_pass)
            counts[key]["attempts"] += 1
            if decision.allowed:
                counts[key]["accepted"] += 1
                counts[key]["within_bounds"] += tool.within_bounds(credential, args, live_pass)
            else:
                counts[key]["notes"].add(decision.note)


def _issued(issuing, worker) -> int:
    try:
        issuing.epoch(worker.did)
    except ValueError:
        return 0
    return 1


def _honest(world, issuing, tools, live_pass_for=None):
    out = []
    for w in world.workers:
        plan = world.grants(w, issuing.epoch(w.did))
        for tool in tools:
            credential, args = world.call(w, plan[tool.tool], tool.tool)
            out.append(
                tool.check(credential, args, live_pass_for(w) if live_pass_for else None).allowed
            )
    return out


def _report(name, data):
    print(f"\n[{name}]")
    for key, value in data.items():
        if isinstance(value, dict) and "notes" in value:
            value = {**value, "notes": sorted(value["notes"])}
        print(f"  {key}: {value}")


def _assert_counter(tool):
    assert tool.epoch_refusals_counted == 0
    assert tool.counter.asked == tool.accepted  # a count only for an accepted call


def test_1_publication_delay():
    world, tools, network, issuing, old = _setup(["source"] * 3)
    late = tools[2]
    network.late = {late.name}
    counts = {k: _counts() for k in ("on_time", "late", "after")}
    issued_in_flight: List[int] = []
    ahead: List[Dict[str, Any]] = []
    by_did = {w.did: w for w in world.workers}

    def in_flight(state):
        worker = by_did[state["credentialSubject"]["id"]]
        mine = {worker.did: old[worker.did]}
        issued_in_flight.append(_issued(issuing, worker))
        for tool in tools[:2]:
            _attempts(world, tool, mine, counts, "on_time", workers=[worker])
        _attempts(world, late, mine, counts, "late", workers=[worker])
        plan = world.grants(worker, N + 1)  # as a misordered issuer would
        credential, args = world.call(worker, plan[late.tool], late.tool)
        asked = late.counter.asked
        decision = late.check(credential, args)
        ahead.append(
            {
                "call": (credential, args),
                "note": decision.note,
                "refused": not decision.allowed,
                "counted": late.counter.asked != asked,
            }
        )

    network.in_flight = in_flight
    for w in world.workers:
        issuing.cancel(w.did)
    network.in_flight = None
    after_catch_up = []
    for item in ahead:
        first = late.check(*item["call"])
        second = late.check(*item["call"])
        after_catch_up.append((first.allowed, second.reason))
    for tool in tools:
        _attempts(world, tool, old, counts, "after")
    honest = _honest(world, issuing, tools)
    _report(
        "governor test 1: publication delay",
        {
            **counts,
            "issuing_epoch_in_flight": sum(issued_in_flight),
            "ahead_refused": sum(a["refused"] for a in ahead),
            "ahead_notes": sorted({a["note"] for a in ahead}),
            "ahead_counted": sum(a["counted"] for a in ahead),
            "ahead_accepted_once_after_catch_up": sum(
                x == (True, "credential already used") for x in after_catch_up
            ),
            "honest_accepted": f"{sum(honest)}/{len(honest)}",
            "counter_asked": {t.name: t.counter.asked for t in tools},
            "accepted": {t.name: t.accepted for t in tools},
        },
    )
    assert sum(issued_in_flight) == 0
    assert counts["on_time"]["attempts"] == 2 * WORKERS * ATTEMPTS
    assert counts["on_time"]["accepted"] == 0
    assert counts["late"]["accepted"] == counts["late"]["within_bounds"]
    assert len(ahead) == WORKERS and all(a["refused"] for a in ahead)
    assert {a["note"] for a in ahead} == {f"grant_epoch_ahead:grant={N + 1},current={N}"}
    assert not any(a["counted"] for a in ahead)
    assert all(x == (True, "credential already used") for x in after_catch_up)
    assert counts["after"]["accepted"] == 0
    assert all(honest)
    for tool in tools:
        _assert_counter(tool)


def test_2_publication_loss():
    world, tools, network, issuing, old = _setup(["source"] * 3)
    lost = tools[2]
    network.down = {lost.name}
    raised = 0
    for w in world.workers:
        try:
            issuing.cancel(w.did)
        except ConnectionError:
            raised += 1
    issued_while_failed = sum(_issued(issuing, w) for w in world.workers)
    counts = {k: _counts() for k in ("received", "lost", "after_retry", "after_retry_n1")}
    for tool in tools[:2]:
        _attempts(world, tool, old, counts, "received")
    _attempts(world, lost, old, counts, "lost")
    network.down = set()
    for w in world.workers:
        issuing.cancel(w.did)
    retry = {issuing.epoch(w.did) for w in world.workers}
    skipped = {w.did: [world.grants(w, N + 1)] for w in world.workers}
    for tool in tools:
        _attempts(world, tool, old, counts, "after_retry")
        _attempts(world, tool, skipped, counts, "after_retry_n1")
    honest = _honest(world, issuing, tools)
    _report(
        "governor test 2: publication loss",
        {
            **counts,
            "publishes_that_raised": f"{raised}/{WORKERS}",
            "issuing_epochs_while_failed": issued_while_failed,
            "retry_epoch": sorted(retry),
            "honest_accepted": f"{sum(honest)}/{len(honest)}",
        },
    )
    assert raised == WORKERS and issued_while_failed == 0
    assert counts["received"]["accepted"] == 0
    assert counts["lost"]["accepted"] == counts["lost"]["within_bounds"]
    assert retry == {N + 2}
    assert counts["after_retry"]["accepted"] == 0
    assert counts["after_retry_n1"]["accepted"] == 0
    assert all(honest)
    for tool in tools:
        _assert_counter(tool)


def test_3_partition_then_heal():
    world, tools, network, issuing, old = _setup(["source"] * 4)
    cut = tools[2:]
    network.down = {t.name for t in cut}
    for w in world.workers:
        with pytest.raises(ConnectionError):
            issuing.cancel(w.did)
    n1 = {w.did: network.last[w.did] for w in world.workers}
    issued_during = sum(_issued(issuing, w) for w in world.workers)
    keys = ("reachable", "cut", "cut_unseen", "healed_n1", "after_retry", "after_retry_n1")
    counts = {k: _counts() for k in keys}
    for tool in tools[:2]:
        _attempts(world, tool, old, counts, "reachable")
    unseen = {w.did: [world.grants(w, N + 1)] for w in world.workers}
    for tool in cut:
        _attempts(world, tool, old, counts, "cut")
        _attempts(world, tool, unseen, counts, "cut_unseen")
    network.down = set()
    for tool in cut:  # the partition heals and epoch n+1 arrives
        for w in world.workers:
            tool.take(n1[w.did])
    for tool in tools:
        _attempts(world, tool, old, counts, "healed_n1")
    for w in world.workers:
        issuing.cancel(w.did)
    held = {w.did: [world.grants(w, N + 1)] for w in world.workers}
    for tool in tools:
        _attempts(world, tool, old, counts, "after_retry")
        _attempts(world, tool, held, counts, "after_retry_n1")
    honest = _honest(world, issuing, tools)
    _report(
        "governor test 3: partition, then heal",
        {
            **counts,
            "issuing_epochs_during_partition": issued_during,
            "honest_accepted": f"{sum(honest)}/{len(honest)}",
            "counter_asked": {t.name: t.counter.asked for t in tools},
            "accepted": {t.name: t.accepted for t in tools},
        },
    )
    assert issued_during == 0
    assert counts["reachable"]["accepted"] == 0
    assert counts["cut"]["accepted"] == counts["cut"]["within_bounds"]
    assert counts["cut_unseen"]["accepted"] == 0
    assert counts["healed_n1"]["accepted"] == 0
    assert counts["after_retry"]["accepted"] == 0
    assert counts["after_retry_n1"]["accepted"] == 0
    assert all(honest)
    for tool in tools:
        _assert_counter(tool)


@pytest.mark.parametrize("held", ["old", "new"])
def test_4_tiers_under_a_cancel(held):
    world, tools, network, issuing, old = _setup(["plain", "epochs", "sensitive", "critical"])
    starts = dict(network.last)
    by_mode = {t.mode: t for t in tools}
    before = {w.did: world.live_pass(w, starts[w.did]) for w in world.workers}
    control = {m: _counts() for m in by_mode}
    for mode, tool in by_mode.items():
        _attempts(world, tool, old, control, mode, lambda w: before[w.did])
    for w in world.workers:
        issuing.cancel(w.did)
    news = {w.did: network.last[w.did] for w in world.workers}
    now = (
        before if held == "old" else {w.did: world.live_pass(w, news[w.did]) for w in world.workers}
    )
    counts = {m: _counts() for m in by_mode}
    for mode, tool in by_mode.items():
        _attempts(world, tool, old, counts, mode, lambda w: now[w.did])
    fresh = {w.did: world.live_pass(w, news[w.did]) for w in world.workers}
    honest = {m: _honest(world, issuing, [t], lambda w: fresh[w.did]) for m, t in by_mode.items()}
    _report(
        f"governor test 4: tiers under a cancel, live_pass minted under the {held} state",
        {
            "control_before_cancel": {m: c["accepted"] for m, c in control.items()},
            **{f"post_cancel_{m}": c for m, c in counts.items()},
            "honest_accepted": {m: f"{sum(v)}/{len(v)}" for m, v in honest.items()},
        },
    )
    for mode in by_mode:
        assert control[mode]["accepted"] == WORKERS * ATTEMPTS
    assert counts["sensitive"]["accepted"] == 0
    assert counts["critical"]["accepted"] == 0
    assert counts["epochs"]["accepted"] == 0
    assert counts["plain"]["accepted"] == counts["plain"]["within_bounds"]
    assert all(all(v) for v in honest.values())
    for tool in tools:
        _assert_counter(tool)
