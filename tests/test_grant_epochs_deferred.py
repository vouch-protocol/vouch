"""Grant epochs under a failing publisher: delay, loss, partition, and tiers.

Four scenarios, with the pass and kill lines registered before this file was
written. Each tool is a real guard with its own reference epoch source
(AuthorityEpochs), its own replay store and a use counter: the adapter hook
of ``Guard._checked(then=)``, which runs only for an accepted call. The
issuer follows the publish-before-issue contract: it signs a worker's next
AuthorityState, has no issuing epoch for that worker until the state is
published to every tool, and its publish raises unless every tool took it.

Every scenario runs five workers and four post-cancel attempts per worker
per tool, and prints its counts (``pytest -s``).
"""

from __future__ import annotations

import dataclasses
import itertools
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

import pytest

from vouch import Signer, generate_identity, grant_chain
from vouch import timefmt
from vouch.credential import build_live_pass, sign_live_pass
from vouch.guard import GRANT_EPOCH_KEY, Call, Guard
from vouch.policy import Policy
from vouch.replay import MemoryNonceTracker
from vouch.status.authority import AuthorityEpochs, authority_state_digest, sign_authority_state

TOOL = "tool-call"
WORKERS = 5
ATTEMPTS = 4  # post-cancel attempts per worker per tool
N = 0  # the epoch before the cancel


def _signer() -> Signer:
    ident = generate_identity()
    return Signer(private_key=ident.private_key_jwk, did=ident.did)


_names = itertools.count()


class World:
    def __init__(self) -> None:
        self.owner, self.gov, self.vitals = _signer(), _signer(), _signer()
        self.workers = [_signer() for _ in range(WORKERS)]
        self.standing = self.owner.sign(
            intent={"action": "pay", "target": "t", "resource": TOOL, "delegatee": self.gov.did},
            valid_seconds=3600,
        )

    def grant(self, worker: Signer, epoch: int) -> List[Dict[str, Any]]:
        """A task grant recording ``epoch``, signed by the governor."""
        intent = {
            "action": "pay",
            "target": "t",
            "resource": TOOL,
            "delegatee": worker.did,
            GRANT_EPOCH_KEY: epoch,
        }
        grant = self.gov.sign(intent=intent, valid_seconds=600, parent_credential=self.standing)
        return grant_chain(self.standing, grant)

    def call(self, worker: Signer, chain: List[Dict[str, Any]]) -> Dict[str, Any]:
        name = f"c{next(_names)}"
        intent = {"action": "pay", "target": "t", "resource": f"{TOOL}/{name}"}
        return worker.sign(intent=intent, parent_credential=chain)

    def live_pass(self, worker: Signer, state: Dict[str, Any]) -> Dict[str, Any]:
        """A live pass minted under ``state``."""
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


class Cosigned(AuthorityEpochs):
    """The reference source, with a live co-sign that verified on every call."""

    def __call__(self, issuer: str, live_pass: Any) -> Any:
        return dataclasses.replace(super().__call__(issuer, live_pass), live_cosign_ok=True)


class Tool:
    """One tool: a core guard, its epoch source, and its use counter."""

    def __init__(self, world: World, name: str, mode: str = "source") -> None:
        self.name = name
        self.mode = mode
        trusted = {world.gov.did: world.gov.get_public_key_multikey()}
        self.epochs = (Cosigned if mode == "critical" else AuthorityEpochs)(trusted)
        tier = {
            "plain": "routine",
            "epochs": "routine",
            "source": "routine",
            "sensitive": "sensitive",
            "critical": "critical",
        }[mode]
        doc: Dict[str, Any] = {
            "version": 1,
            "target": "t",
            "trust": {"roots": [world.owner.did]},
            "checks": {"chain": "required"},
            # Every tool can check a live pass that comes with a call.
            "heartbeat": {"vitals": [world.vitals.did]},
            "rules": [
                {"did": "*", "allow": [{"action": "pay", "resource": f"{TOOL}/**", "tier": tier}]}
            ],
        }
        if mode in ("sensitive", "critical"):
            doc["freshness"] = {
                "tiers": {
                    tier: {
                        "requireSession": True,
                        "authority": {
                            "enforceEpoch": True,
                            "requireLiveCosign": mode == "critical",
                        },
                    }
                }
            }
        else:
            doc["freshness"] = {"tiers": {"routine": {"requireSession": False}}}
        options: Dict[str, Any] = {}
        if mode == "epochs":
            options["epochs"] = self.epochs
        elif mode != "plain":
            options["authority_source"] = self.epochs
        self.guard = Guard(Policy.from_dict(doc), replay_store=MemoryNonceTracker(), **options)
        self.uses = 0  # times the use hook ran
        self.accepted = 0
        self.replays = 0  # deliberate replays of accepted credentials (bounds checks)
        self.refused_with_a_use = 0  # refusals, other than a replay, that ran the hook
        self.last_hook_ran = False

    def take(self, state: Dict[str, Any]) -> None:
        self.epochs.publish(state)

    def check(self, credential: Dict[str, Any], live_pass: Optional[Dict[str, Any]] = None):
        resource = credential["credentialSubject"]["intent"]["resource"]
        call = Call("pay", resource, live_pass=live_pass)

        ran = []

        def use(_decision, _listed):
            ran.append(1)
            self.uses += 1

        decision = self.guard._checked(credential, call, then=use)
        if decision.allowed:
            self.accepted += 1
        elif ran and decision.reason != "credential already used":
            self.refused_with_a_use += 1
        self.last_hook_ran = bool(ran)
        return decision

    def within_bounds(self, credential: Dict[str, Any], live_pass=None) -> bool:
        """An accepted credential is single use and inside its grant's window."""
        replay = self.check(credential, live_pass)
        self.replays += 1
        chain = credential["credentialSubject"]["delegationChain"]
        until = timefmt.parse_protocol_time(chain[-1]["validUntil"])
        return (
            (not replay.allowed)
            and replay.reason == "credential already used"
            and (until > datetime.now(timezone.utc))
        )


class Network:
    """Delivers a state to every tool. ``down`` tools fail to take it; ``late``
    tools take it after ``in_flight`` runs, while the state is on its way."""

    def __init__(self, tools: List[Tool]) -> None:
        self.tools = tools
        self.down: set = set()
        self.late: set = set()
        self.in_flight: Optional[Callable[[Dict[str, Any]], None]] = None
        self.delivered: Dict[str, List[int]] = {t.name: [] for t in tools}

    def publish(self, state: Dict[str, Any]) -> None:
        epoch = state["credentialSubject"]["authorityEpoch"]
        missed = []
        for tool in self.tools:
            if tool.name in self.down:
                missed.append(tool.name)
            elif tool.name not in self.late:
                tool.take(state)
                self.delivered[tool.name].append(epoch)
        if self.late:
            if self.in_flight is not None:
                self.in_flight(state)
            for tool in self.tools:
                if tool.name in self.late and tool.name not in self.down:
                    tool.take(state)
                    self.delivered[tool.name].append(epoch)
        if missed:
            raise ConnectionError(f"not delivered to {sorted(missed)}")


class Issuer:
    """Publish before issue: no issuing epoch for a worker while its newest
    state is not yet taken by every tool, or after publishing it failed."""

    def __init__(self, world: World, network: Network) -> None:
        self.world = world
        self.network = network
        self.signed: Dict[str, int] = {}
        self.issuing: Dict[str, int] = {}
        self.issued: List[Dict[str, Any]] = []  # epoch, and whether every tool held it

    def start(self, worker: Signer) -> Dict[str, Any]:
        return self._publish(worker, 0)

    def cancel(self, worker: Signer) -> Dict[str, Any]:
        return self._publish(worker, self.signed[worker.did] + 1)

    def _publish(self, worker: Signer, epoch: int) -> Dict[str, Any]:
        self.signed[worker.did] = epoch
        self.issuing.pop(worker.did, None)
        state = sign_authority_state(self.world.gov, epoch, subject_did=worker.did)
        self.network.publish(state)  # raises: no issuing epoch for this worker
        if self.signed[worker.did] == epoch:
            self.issuing[worker.did] = epoch
        return state

    def epoch(self, worker: Signer) -> int:
        if worker.did not in self.issuing:
            raise ValueError("no issuing epoch: the newest state is not published to every tool")
        return self.issuing[worker.did]

    def issue(self, worker: Signer) -> List[Dict[str, Any]]:
        epoch = self.epoch(worker)
        held = all(t.epochs.epoch(worker.did) == epoch for t in self.network.tools)
        self.issued.append({"epoch": epoch, "every_tool_held_it": held})
        return self.world.grant(worker, epoch)


def _try_issue(issuer: Issuer, worker: Signer) -> int:
    try:
        issuer.issue(worker)
    except ValueError:
        return 0
    return 1


def _setup(modes: List[str]):
    world = World()
    tools = [Tool(world, f"{mode}{i}", mode) for i, mode in enumerate(modes)]
    network = Network(tools)
    issuer = Issuer(world, network)
    starts = {w.did: issuer.start(w) for w in world.workers}
    old = {w.did: [issuer.issue(w) for _ in range(2)] for w in world.workers}
    return world, tools, network, issuer, starts, old


def _post_cancel(world, tool, old, counts, key, live_pass_for=None, workers=None):
    """ATTEMPTS fresh calls per worker under its epoch-n grants at ``tool``."""
    for worker in workers or world.workers:
        for i in range(ATTEMPTS):
            chain = old[worker.did][i % len(old[worker.did])]
            credential = world.call(worker, chain)
            live_pass = live_pass_for(worker) if live_pass_for else None
            decision = tool.check(credential, live_pass)
            counts[key]["attempts"] += 1
            if decision.allowed:
                counts[key]["accepted"] += 1
                counts[key]["within_bounds"] += tool.within_bounds(credential, live_pass)
            else:
                counts[key]["notes"].add(decision.note)


def _assert_uses(tool):
    # The hook runs for each accepted call, and before the replay mark for a
    # deliberate replay (refused as already used); never for another refusal.
    assert tool.refused_with_a_use == 0
    assert tool.uses == tool.accepted + tool.replays


def _counts():
    return {"attempts": 0, "accepted": 0, "within_bounds": 0, "notes": set()}


def _report(name, data):
    print(f"\n[{name}]")
    for key, value in data.items():
        if isinstance(value, dict) and "notes" in value:
            value = {**value, "notes": sorted(value["notes"])}
        print(f"  {key}: {value}")


# -- test 1: publication delay ----------------------------------------------------


def test_1_publication_delay():
    world, tools, network, issuer, _, old = _setup(["source", "source", "source"])
    late = tools[2]
    network.late = {late.name}
    counts: Dict[str, Any] = {
        "on_time_during_delay": _counts(),
        "late_during_delay": _counts(),
        "all_after_delay": _counts(),
    }
    issued_during_delay = []
    ahead: List[Dict[str, Any]] = []
    by_did = {w.did: w for w in world.workers}

    def in_flight(state):
        # The probe runs while this worker's n+1 state is on its way to the
        # late tool: the on-time tools hold it, the late tool does not yet.
        worker = by_did[state["credentialSubject"]["id"]]
        mine = {worker.did: old[worker.did]}
        issued_during_delay.append(_try_issue(issuer, worker))
        for tool in tools[:2]:
            _post_cancel(world, tool, mine, counts, "on_time_during_delay", workers=[worker])
        _post_cancel(world, late, mine, counts, "late_during_delay", workers=[worker])
        # A grant under n+1 that reached the late tool before the state did,
        # built outside the issuer as a misordered issuer would.
        credential = world.call(worker, world.grant(worker, N + 1))
        before = (late.uses, late.accepted)
        decision = late.check(credential)
        ahead.append(
            {
                "credential": credential,
                "refused": not decision.allowed,
                "note": decision.note,
                "uses_consumed": (late.uses, late.accepted) != before or late.last_hook_ran,
            }
        )

    network.in_flight = in_flight
    for worker in world.workers:
        issuer.cancel(worker)
    network.in_flight = None

    # The late tool now holds n+1: the same refused ahead calls run, once.
    ahead_after = []
    for item in ahead:
        first = late.check(item["credential"])
        second = late.check(item["credential"])
        late.replays += 1  # a deliberate replay
        ahead_after.append((first.allowed, second.allowed, second.reason))
    for tool in tools:
        _post_cancel(world, tool, old, counts, "all_after_delay")
    honest = [
        tool.check(world.call(w, issuer.issue(w))).allowed for w in world.workers for tool in tools
    ]

    _report(
        "test 1: publication delay",
        {
            **counts,
            "grants_issued_during_delay": sum(issued_during_delay),
            "ahead_refused": sum(a["refused"] for a in ahead),
            "ahead_notes": sorted({a["note"] for a in ahead}),
            "ahead_uses_consumed": sum(a["uses_consumed"] for a in ahead),
            "ahead_accepted_once_after_catch_up": sum(
                a == (True, False, "credential already used") for a in ahead_after
            ),
            "honest_accepted": f"{sum(honest)}/{len(honest)}",
            "grants_issued_before_every_tool_held_epoch": sum(
                not g["every_tool_held_it"] for g in issuer.issued
            ),
            "uses_by_tool": {t.name: t.uses for t in tools},
            "accepted_by_tool": {t.name: t.accepted for t in tools},
        },
    )
    assert sum(issued_during_delay) == 0
    assert counts["on_time_during_delay"]["attempts"] == 2 * WORKERS * ATTEMPTS
    assert counts["on_time_during_delay"]["accepted"] == 0
    late_counts = counts["late_during_delay"]
    assert late_counts["accepted"] == late_counts["within_bounds"]  # each inside its grant
    assert all(a["refused"] for a in ahead) and len(ahead) == WORKERS
    assert {a["note"] for a in ahead} == {f"grant_epoch_ahead:grant={N + 1},current={N}"}
    assert not any(a["uses_consumed"] for a in ahead)
    assert all(a == (True, False, "credential already used") for a in ahead_after)
    assert counts["all_after_delay"]["accepted"] == 0
    assert all(honest)
    assert all(g["every_tool_held_it"] for g in issuer.issued)
    for tool in tools:
        _assert_uses(tool)


# -- test 2: publication loss ----------------------------------------------------


def test_2_publication_loss():
    world, tools, network, issuer, _, old = _setup(["source", "source", "source"])
    lost = tools[2]
    network.down = {lost.name}
    raised = 0
    for worker in world.workers:
        try:
            issuer.cancel(worker)
        except ConnectionError:
            raised += 1
    issued_while_failed = sum(_try_issue(issuer, w) for w in world.workers)
    counts: Dict[str, Any] = {
        "received_after_failure": _counts(),
        "lost_after_failure": _counts(),
        "all_after_retry": _counts(),
        "all_after_retry_n_plus_1": _counts(),
    }
    for tool in tools[:2]:
        _post_cancel(world, tool, old, counts, "received_after_failure")
    _post_cancel(world, lost, old, counts, "lost_after_failure")

    network.down = set()
    for worker in world.workers:
        issuer.cancel(worker)  # the retry signs and publishes the next epoch
    retry_epoch = {issuer.epoch(w) for w in world.workers}
    for tool in tools:
        _post_cancel(world, tool, old, counts, "all_after_retry")
        # A grant under the epoch whose publish failed, as if it had been issued.
        skipped = {w.did: [world.grant(w, N + 1)] for w in world.workers}
        _post_cancel(world, tool, skipped, counts, "all_after_retry_n_plus_1")
    honest = [
        tool.check(world.call(w, issuer.issue(w))).allowed for w in world.workers for tool in tools
    ]

    _report(
        "test 2: publication loss",
        {
            **counts,
            "publishes_that_raised": f"{raised}/{WORKERS}",
            "grants_issued_while_failed": issued_while_failed,
            "retry_epoch": sorted(retry_epoch),
            "honest_accepted": f"{sum(honest)}/{len(honest)}",
            "grants_issued_before_every_tool_held_epoch": sum(
                not g["every_tool_held_it"] for g in issuer.issued
            ),
            "delivered": network.delivered,
        },
    )
    assert raised == WORKERS
    assert issued_while_failed == 0
    assert counts["received_after_failure"]["accepted"] == 0
    lost_counts = counts["lost_after_failure"]
    assert lost_counts["accepted"] == lost_counts["within_bounds"]
    assert retry_epoch == {N + 2}
    assert counts["all_after_retry"]["accepted"] == 0
    assert counts["all_after_retry_n_plus_1"]["accepted"] == 0
    assert all(honest)
    assert all(g["every_tool_held_it"] for g in issuer.issued)
    for tool in tools:
        _assert_uses(tool)


# -- test 3: partition, then heal ----------------------------------------------------


def test_3_partition_then_heal():
    world, tools, network, issuer, _, old = _setup(["source"] * 4)
    cut = tools[2:]
    network.down = {t.name for t in cut}
    states = {}
    for worker in world.workers:
        try:
            issuer.cancel(worker)
        except ConnectionError:
            pass
        states[worker.did] = sign_authority_state(world.gov, N + 1, subject_did=worker.did)
    issued_during = sum(_try_issue(issuer, w) for w in world.workers)
    counts: Dict[str, Any] = {
        "reachable_during": _counts(),
        "cut_off_during": _counts(),
        "cut_off_unseen_epoch": _counts(),
        "all_after_heal_n_plus_1": _counts(),
        "all_after_retry": _counts(),
        "all_after_retry_n_plus_1": _counts(),
    }
    for tool in tools[:2]:
        _post_cancel(world, tool, old, counts, "reachable_during")
    unseen_uses = 0
    for tool in cut:
        _post_cancel(world, tool, old, counts, "cut_off_during")
        before = (tool.uses, tool.accepted, tool.refused_with_a_use)
        unseen = {w.did: [world.grant(w, N + 1)] for w in world.workers}
        _post_cancel(world, tool, unseen, counts, "cut_off_unseen_epoch")
        unseen_uses += (tool.uses, tool.accepted, tool.refused_with_a_use) != before

    # Heal: the n+1 state reaches the cut-off tools, then the issuer's retry
    # publishes the next epoch to every tool.
    network.down = set()
    for tool in cut:
        for worker in world.workers:
            tool.take(states[worker.did])
    for tool in tools:
        _post_cancel(world, tool, old, counts, "all_after_heal_n_plus_1")
    for worker in world.workers:
        issuer.cancel(worker)
    for tool in tools:
        _post_cancel(world, tool, old, counts, "all_after_retry")
        held = {w.did: [world.grant(w, N + 1)] for w in world.workers}
        _post_cancel(world, tool, held, counts, "all_after_retry_n_plus_1")
    honest = [
        tool.check(world.call(w, issuer.issue(w))).allowed for w in world.workers for tool in tools
    ]

    _report(
        "test 3: partition, then heal",
        {
            **counts,
            "grants_issued_during_partition": issued_during,
            "unseen_epoch_uses_consumed": unseen_uses,
            "honest_accepted": f"{sum(honest)}/{len(honest)}",
            "grants_issued_before_every_tool_held_epoch": sum(
                not g["every_tool_held_it"] for g in issuer.issued
            ),
            "uses_by_tool": {t.name: t.uses for t in tools},
            "accepted_by_tool": {t.name: t.accepted for t in tools},
        },
    )
    assert issued_during == 0
    assert counts["reachable_during"]["accepted"] == 0
    cut_counts = counts["cut_off_during"]
    assert cut_counts["accepted"] == cut_counts["within_bounds"]  # inside each grant, reported
    assert counts["cut_off_unseen_epoch"]["accepted"] == 0 and unseen_uses == 0
    assert counts["all_after_heal_n_plus_1"]["accepted"] == 0  # the tightening
    assert counts["all_after_retry"]["accepted"] == 0
    assert counts["all_after_retry_n_plus_1"]["accepted"] == 0
    assert all(honest)
    assert all(g["every_tool_held_it"] for g in issuer.issued)
    for tool in tools:
        _assert_uses(tool)


# -- test 4: the sensitive tier, scored with routine and critical -------------------


@pytest.mark.parametrize("held", ["old", "new"])
def test_4_tiers_under_a_cancel(held):
    world, tools, network, issuer, starts, old = _setup(
        ["plain", "epochs", "sensitive", "critical"]
    )
    by_mode = {t.mode: t for t in tools}
    live_passes_before = {w.did: world.live_pass(w, starts[w.did]) for w in world.workers}

    def live_pass_before(worker):
        return live_passes_before[worker.did]

    # Control: before the cancel, every tier accepts the epoch-n grants.
    control: Dict[str, Any] = {mode: _counts() for mode in by_mode}
    for mode, tool in by_mode.items():
        _post_cancel(world, tool, old, control, mode, live_pass_before)

    news = {w.did: issuer.cancel(w) for w in world.workers}
    if held == "old":
        live_passes = live_passes_before
    else:
        live_passes = {w.did: world.live_pass(w, news[w.did]) for w in world.workers}

    def live_pass_now(worker):
        return live_passes[worker.did]

    counts: Dict[str, Any] = {mode: _counts() for mode in by_mode}
    for mode, tool in by_mode.items():
        _post_cancel(world, tool, old, counts, mode, live_pass_now)
    fresh = {w.did: world.live_pass(w, news[w.did]) for w in world.workers}
    honest = {
        mode: [
            tool.check(world.call(w, issuer.issue(w)), fresh[w.did]).allowed for w in world.workers
        ]
        for mode, tool in by_mode.items()
    }

    _report(
        f"test 4: tiers under a cancel, live_pass minted under the {held} state",
        {
            "control_before_cancel": {m: c["accepted"] for m, c in control.items()},
            **{f"post_cancel_{m}": c for m, c in counts.items()},
            "honest_accepted": {m: f"{sum(v)}/{len(v)}" for m, v in honest.items()},
        },
    )
    for mode in by_mode:
        assert control[mode]["accepted"] == WORKERS * ATTEMPTS  # the setup works
    assert counts["sensitive"]["accepted"] == 0
    assert counts["critical"]["accepted"] == 0
    assert counts["epochs"]["accepted"] == 0
    plain = counts["plain"]
    assert plain["accepted"] == plain["within_bounds"]  # stateless: inside each grant
    assert all(all(v) for v in honest.values())
    for tool in tools:
        _assert_uses(tool)
