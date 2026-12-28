"""
Pacing Profile state: running totals, the pace in force, and the answers that
must not depend on list order, on the clock being moved, or on a restart.
"""

import copy
import dataclasses
import itertools
import json
import pickle
import random
import sys
import threading
import time
from datetime import datetime, timedelta, timezone

import pytest

from vouch import Signer, generate_identity
from vouch.profiles.pacing import (
    AdmissionController,
    AuthorshipGraph,
    LivenessChain,
    NonceLedger,
    PacingError,
    accumulate,
    authorize_step,
    authorship_credential,
    check_load,
    compute_mandate,
    concern_object,
    declared_ledger,
    effective_lambda,
    endorse_authorization,
    evaluate_predicate,
    evaluate_release,
    identifier_for,
    load_authorization,
    open_round,
    oversight_receipt,
    pace_epoch,
    reconcile,
    select_epoch,
)
from vouch.profiles.pacing import custody as custody_mod
from vouch.profiles.pacing import disclosure as disclosure_mod
from vouch.profiles.pacing import dissent as dissent_mod
from vouch.profiles.pacing import load_auth as load_mod
from vouch.profiles.pacing import oversight as oversight_mod
from vouch.profiles.pacing import pace as pace_mod
from vouch.profiles.pacing import recursion as recursion_mod
from vouch.profiles.pacing._common import base_credential
from vouch.timefmt import ProtocolTimeError

T0 = datetime(2026, 9, 1, tzinfo=timezone.utc)
HOUR = timedelta(hours=1)


def identity(domain):
    keypair = generate_identity(domain=domain)
    return keypair, Signer(private_key=keypair.private_key_jwk, did=keypair.did)


@pytest.fixture
def busy_threads():
    """Switch threads as often as Python allows, so threads really do overlap."""
    before = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)
    yield
    sys.setswitchinterval(before)


def run_together(work, count):
    """Run ``work(index)`` in ``count`` threads that all start at once."""
    start = threading.Barrier(count)
    failures = []

    def body(index):
        start.wait()
        try:
            work(index)
        except Exception as exc:  # shown to the test, which decides
            failures.append(exc)

    threads = [threading.Thread(target=body, args=(index,)) for index in range(count)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    return failures


# ---------------------------------------------------------------------------
# Compute custody
# ---------------------------------------------------------------------------


class SlowSigner:
    """A signer that lets other threads run while it signs."""

    def __init__(self, signer):
        self._signer = signer

    def __getattr__(self, name):
        time.sleep(0.0005)
        return getattr(self._signer, name)


class TestAdmission:
    def _setup(self, *, envelope=100, ceiling=None, **extra):
        principal_kp, principal = identity("regulator.example.org")
        operator_kp, operator = identity("operator.example.com")
        provider_kp, provider = identity("cloud.example.net")
        mandate = compute_mandate(
            principal,
            operator_did=operator.get_did(),
            period="P1",
            envelope=envelope,
            per_workload_ceiling=ceiling,
        )
        if extra:
            subject = dict(mandate["credentialSubject"], **extra)
            mandate = base_credential(principal, custody_mod.MANDATE_TYPE, subject)
        self.keys = (principal_kp, operator_kp, operator, provider_kp)
        return mandate, provider, self._controller(mandate, provider)

    def _controller(self, mandate, provider, **state):
        return AdmissionController(
            mandate=mandate,
            mandate_public_key=self.keys[0].public_key_jwk,
            provider_did=provider.get_did(),
            **state,
        )

    def test_workloads_that_arrive_together_stay_within_the_envelope(self, busy_threads):
        _, provider, controller = self._setup()
        slow = SlowSigner(provider)
        receipts = []

        def admit(index):
            receipt, _ = controller.admit(
                slow, workload_id="w%d" % index, period="P1", magnitude=10
            )
            if receipt is not None:
                receipts.append(receipt)

        assert run_together(admit, 20) == []
        assert len(receipts) == 10
        assert controller.tally == 100
        assert sum(controller.admitted.values()) == 100

    @pytest.mark.parametrize("ceiling", [10.5, "10", 10.0, True, -1, [10], {"max": 10}])
    def test_a_ceiling_that_is_not_a_whole_number_admits_nothing(self, ceiling):
        _, provider, controller = self._setup(perWorkloadCeiling=ceiling)
        for magnitude in (0, 1, 60):
            receipt, why = controller.admit(
                provider, workload_id="w", period="P1", magnitude=magnitude
            )
            assert receipt is None
            assert why == custody_mod.REASON_MALFORMED_MANDATE
        assert controller.tally == 0
        assert controller.ceiling == 0

    def test_a_mandate_with_no_ceiling_still_admits(self):
        for extra in ({}, {"perWorkloadCeiling": None}):
            _, provider, controller = self._setup(**extra)
            assert controller.ceiling is None
            receipt, why = controller.admit(provider, workload_id="w", period="P1", magnitude=60)
            assert why is None and receipt is not None

    def test_a_negative_ceiling_is_refused_when_the_mandate_is_made(self):
        _, principal = identity("regulator.example.org")
        with pytest.raises(PacingError):
            compute_mandate(
                principal,
                operator_did="did:web:operator.example.com",
                period="P1",
                envelope=100,
                per_workload_ceiling=-1,
            )

    def test_one_workload_admitted_in_parts_is_added_up(self):
        mandate, provider, controller = self._setup()
        receipts = [
            controller.admit(provider, workload_id="w", period="P1", magnitude=5)[0]
            for _ in range(11)
        ]
        assert controller.tally == 55
        assert controller.admitted == {"w": 55}
        principal_kp, operator_kp, operator, provider_kp = self.keys
        ledger = declared_ledger(
            operator, period="P1", entries=[{"workload": "w", "magnitude": 55}], mandate=mandate
        )
        assert (
            reconcile(
                ledger=ledger,
                receipts=receipts,
                operator_public_key=operator_kp.public_key_jwk,
                provider_public_keys={provider.get_did(): provider_kp.public_key_jwk},
                mandate=mandate,
                mandate_public_key=principal_kp.public_key_jwk,
            )
            == []
        )

    def test_the_ceiling_covers_all_the_parts_of_one_workload(self):
        _, provider, controller = self._setup(ceiling=40)
        assert controller.admit(provider, workload_id="w", period="P1", magnitude=30)[1] is None
        receipt, why = controller.admit(provider, workload_id="w", period="P1", magnitude=11)
        assert receipt is None
        assert why == custody_mod.REASON_CEILING_EXCEEDED
        assert controller.admit(provider, workload_id="w", period="P1", magnitude=10)[1] is None
        assert controller.admit(provider, workload_id="x", period="P1", magnitude=40)[1] is None

    def test_a_workload_needs_a_name(self):
        _, provider, controller = self._setup(ceiling=40)
        for name in ("", None, 7, ["w"]):
            with pytest.raises(PacingError):
                controller.admit(provider, workload_id=name, period="P1", magnitude=1)
        assert (controller.tally, controller.admitted) == (0, {})

    def test_a_saved_total_carries_over_a_restart(self):
        mandate, provider, controller = self._setup()
        controller.admit(provider, workload_id="w", period="P1", magnitude=70)
        saved = {"tally": controller.tally, "admitted": dict(controller.admitted)}
        again = self._controller(mandate, provider, **saved)
        receipt, why = again.admit(provider, workload_id="x", period="P1", magnitude=40)
        assert receipt is None
        assert why == custody_mod.REASON_ENVELOPE_EXCEEDED

    @pytest.mark.parametrize(
        "state",
        [
            {"admitted": {"w": 70}},
            {"tally": 10, "admitted": {"w": 70}},
            {"tally": -5},
            {"tally": "0"},
            {"tally": float("nan")},
            {"tally": 100, "admitted": {"w": "70"}},
            {"tally": 1, "admitted": [("w", 1)]},
            {"tally": 1, "admitted": []},
            {"tally": 1, "admitted": "w"},
            {"tally": 1, "admitted": {1: 1}},
        ],
    )
    def test_a_saved_total_that_does_not_add_up_is_refused(self, state):
        mandate, provider, _ = self._setup()
        with pytest.raises(PacingError):
            self._controller(mandate, provider, **state)

    def test_a_controller_can_still_be_copied_and_saved(self):
        _, provider, controller = self._setup()
        controller.admit(provider, workload_id="w", period="P1", magnitude=70)
        assert dataclasses.asdict(controller)["tally"] == 70
        for twin in (
            copy.copy(controller),
            copy.deepcopy(controller),
            pickle.loads(pickle.dumps(controller)),
        ):
            assert twin == controller
            assert twin.admit(provider, workload_id="x", period="P1", magnitude=31)[1] is not None


# ---------------------------------------------------------------------------
# The pace in force
# ---------------------------------------------------------------------------


def _epoch(number, rate, *, at=T0, overrides=None, scope=None):
    return pace_epoch(
        epoch=number,
        pace_lambda=rate,
        effective_from=at,
        class_overrides=overrides,
        scope=scope,
    )


class TestPaceInForce:
    def test_the_faster_of_two_records_with_one_number_wins_in_any_order(self):
        fast, slow = _epoch(5, 1.0), _epoch(5, 0.0)
        later = T0 + HOUR
        assert select_epoch([slow], at_time=later, last_accepted=fast) is fast
        assert select_epoch([fast], at_time=later, last_accepted=slow) is fast
        assert select_epoch([slow, fast], at_time=later) is fast
        assert select_epoch([fast, slow], at_time=later) is fast

    def test_two_records_that_differ_by_class_give_the_faster_rate_for_each_class(self):
        one = _epoch(5, 0.1, overrides={pace_mod.CLASS_IRREVERSIBLE: 0.9})
        two = _epoch(5, 0.2, overrides={pace_mod.CLASS_ELEVATED: 0.05})
        wanted = {
            pace_mod.CLASS_ROUTINE: 0.2,
            pace_mod.CLASS_ELEVATED: 0.1,
            pace_mod.CLASS_CONSEQUENTIAL: 0.2,
            pace_mod.CLASS_IRREVERSIBLE: 0.9,
        }
        for records, accepted in (([one, two], None), ([two, one], None), ([one], two)):
            chosen = select_epoch(records, at_time=T0 + HOUR, last_accepted=accepted)
            assert chosen["epoch"] == 5
            assert {
                name: effective_lambda(chosen, consequence_class=name) for name in wanted
            } == wanted
        assert one["paceLambda"] == 0.1  # the records given are left as they were

    def test_two_records_joined_give_one_record_in_any_order(self):
        one = _epoch(5, 0.1, overrides={pace_mod.CLASS_IRREVERSIBLE: 0.9}, at=T0 - HOUR)
        two = dict(_epoch(5, 0.2, scope=["training"]), statement="second", note={"b": 1, "a": 2})
        three = dict(two, note={"a": 2, "b": 1}, odd={1: "x", "y": float("nan")})
        for first, second in ((one, two), (one, three)):
            joined = select_epoch([first, second], at_time=T0 + HOUR)
            assert joined == select_epoch([second, first], at_time=T0 + HOUR)
            assert joined == select_epoch([second], at_time=T0 + HOUR, last_accepted=first)
            assert (joined["paceLambda"], joined["scope"]) == (0.2, [])
            assert joined["classOverrides"] == {pace_mod.CLASS_IRREVERSIBLE: 0.9}

    def test_the_wider_scope_is_kept(self):
        some = _epoch(5, 0.5, scope=["training"])
        every = _epoch(5, 0.5)
        other = _epoch(5, 0.5, scope=["deployment"])
        assert select_epoch([some, every], at_time=T0 + HOUR) is every
        assert select_epoch([every, some], at_time=T0 + HOUR) is every
        both = select_epoch([some, other], at_time=T0 + HOUR)
        assert sorted(both["scope"]) == ["deployment", "training"]

    def test_the_choice_is_the_same_for_every_order(self):
        records = [
            _epoch(4, 9.0),
            _epoch(5, 0.3),
            _epoch(5, 0.1, overrides={pace_mod.CLASS_IRREVERSIBLE: 2.0}),
            _epoch(5, 0.2, overrides={pace_mod.CLASS_ROUTINE: 0.7}),
            _epoch(6, 9.0, at=T0 + timedelta(days=9)),
        ]
        answers = []
        for seed in range(12):
            shuffled = list(records)
            random.Random(seed).shuffle(shuffled)
            chosen = select_epoch(shuffled, at_time=T0 + HOUR)
            answers.append(
                [
                    effective_lambda(chosen, consequence_class=name)
                    for name in pace_mod.CONSEQUENCE_ORDER
                ]
            )
        assert answers == [[0.7, 0.3, 0.3, 2.0]] * 12

    def test_the_accepted_record_stays_in_force_when_the_clock_goes_back(self):
        accepted = _epoch(5, 1.0, at=T0)
        older = _epoch(4, 0.0, at=T0 - timedelta(days=30))
        back = T0 - HOUR
        assert select_epoch([], at_time=back, last_accepted=accepted) is accepted
        assert select_epoch([older], at_time=back, last_accepted=accepted) is accepted
        # A record nobody accepted yet still waits for its start time.
        assert select_epoch([accepted], at_time=back) is None

    def test_the_joined_record_is_the_same_for_every_order(self):
        """The whole record is the same, and so is its digest."""
        rng = random.Random(11)
        rates = [0.0, 0.1, 0.2, 0.5]
        classes = list(pace_mod.CONSEQUENCE_ORDER)
        for _ in range(150):
            records = []
            for _ in range(rng.choice([2, 3, 4])):
                overrides = {name: rng.choice(rates) for name in classes if rng.random() < 0.4}
                record = _epoch(
                    5,
                    rng.choice(rates),
                    at=T0 + timedelta(seconds=rng.choice([0, 1, 2])),
                    overrides=overrides or None,
                    scope=rng.choice([None, ["train"], ["deploy"], ["train", "deploy"]]),
                )
                records.append(dict(record, statement=rng.choice(["a", "b"])))
            answers = [
                select_epoch(list(order), at_time=T0 + HOUR)
                for order in itertools.permutations(records)
            ]
            answers += [
                select_epoch(records[:i] + records[i + 1 :], at_time=T0 + HOUR, last_accepted=one)
                for i, one in enumerate(records)
            ]
            first = answers[0]
            assert all(answer == first for answer in answers)
            assert len({pace_mod.epoch_digest(answer) for answer in answers}) == 1
            assert [list(answer.get("classOverrides", {})) for answer in answers] == [
                list(first.get("classOverrides", {}))
            ] * len(answers)
            for name in classes:
                wanted = max(
                    (r.get("classOverrides") or {}).get(name, r["paceLambda"]) for r in records
                )
                assert effective_lambda(first, consequence_class=name) == wanted
            # Passed back with the same records, or alone, it stays the answer.
            assert select_epoch(records, at_time=T0 + HOUR, last_accepted=first) == first
            assert select_epoch([], at_time=T0 + HOUR, last_accepted=first) is first

    def test_a_joined_record_is_written_in_one_form(self):
        one = dict(
            _epoch(5, 0.1, overrides={pace_mod.CLASS_IRREVERSIBLE: 0.9}, scope=["b", "a"]),
            statement="one",
        )
        two = _epoch(5, 0.2, overrides={pace_mod.CLASS_ROUTINE: 0.2}, scope=["c"], at=T0 - HOUR)
        three = _epoch(5, 0.2, overrides={pace_mod.CLASS_ELEVATED: 0.05}, scope=["a"])
        joined = select_epoch([three, one, two], at_time=T0 + HOUR)
        assert joined["paceLambda"] == 0.2
        assert joined["scope"] == ["a", "b", "c"]
        # Only the classes whose rate is not the base rate are named.
        assert joined["classOverrides"] == {pace_mod.CLASS_IRREVERSIBLE: 0.9}
        same_rates = [_epoch(5, 0.2, scope=["a"]), _epoch(5, 0.2, scope=["b"])]
        assert "classOverrides" not in select_epoch(same_rates, at_time=T0 + HOUR)

    def test_of_equal_records_the_same_one_comes_back_in_any_order(self):
        one = dict(_epoch(5, 0.0, overrides={pace_mod.CLASS_IRREVERSIBLE: 0.0}), statement="a")
        two = _epoch(5, 0.0, at=T0 - HOUR)
        chosen = select_epoch([one, two], at_time=T0 + HOUR)
        assert chosen in (one, two)
        assert select_epoch([two, one], at_time=T0 + HOUR) is chosen
        assert select_epoch([two], at_time=T0 + HOUR, last_accepted=one) is chosen
        assert select_epoch([one], at_time=T0 + HOUR, last_accepted=two) is chosen

    def test_a_joined_record_has_no_quorum_of_its_own(self):
        """The originals are what the holders endorsed. Keep them to check again."""
        holders = [identity("holder-%d.example.org" % n) for n in range(3)]
        policy = pace_mod.QuorumPolicy(holders=tuple(s.get_did() for _, s in holders), minimum=2)
        keys = {s.get_did(): kp.public_key_jwk for kp, s in holders}
        one = _epoch(5, 0.1, overrides={pace_mod.CLASS_IRREVERSIBLE: 0.9})
        two = _epoch(5, 0.2)
        endorsed = {}
        for name, record in (("one", one), ("two", two)):
            endorsed[name] = [pace_mod.endorse_epoch(s, record) for _, s in holders[:2]]
            assert pace_mod.verify_epoch(record, endorsed[name], policy, keys) == []
        joined = select_epoch([one, two], at_time=T0 + HOUR)
        assert joined not in (one, two)
        again = pace_mod.verify_epoch(joined, endorsed["one"] + endorsed["two"], policy, keys)
        assert pace_mod.REASON_QUORUM_NOT_MET in again
        # After a restart: check the originals again, then pass the joined record back.
        for name, record in (("one", one), ("two", two)):
            assert pace_mod.verify_epoch(record, endorsed[name], policy, keys) == []
        assert select_epoch([one, two], at_time=T0 + HOUR, last_accepted=joined) == joined

    @pytest.mark.parametrize(
        "bad_rate", ["0.0", "fast", None, float("nan"), float("inf"), -1.0, -1, True, 10**400, []]
    )
    def test_a_rate_that_cannot_be_read_keeps_the_refusal(self, bad_rate):
        """Alone, such a record is refused. A slower record beside it changes nothing."""
        slow = _epoch(5, 0.0)
        bad = dict(_epoch(5, 1.0), paceLambda=bad_rate)
        with pytest.raises(PacingError):
            effective_lambda(bad)
        answers = [
            select_epoch([slow, bad], at_time=T0 + HOUR),
            select_epoch([bad, slow], at_time=T0 + HOUR),
            select_epoch([slow], at_time=T0 + HOUR, last_accepted=bad),
            select_epoch([bad], at_time=T0 + HOUR, last_accepted=slow),
            select_epoch([slow, bad, _epoch(5, 2.0)], at_time=T0 + HOUR),
        ]
        for chosen in answers:
            for name in pace_mod.CONSEQUENCE_ORDER:
                with pytest.raises(PacingError):
                    effective_lambda(chosen, consequence_class=name)
                with pytest.raises(PacingError):
                    effective_lambda(chosen, consequence_class=name, default_lambda=0.1)

    def test_a_record_with_no_rate_keeps_the_refusal(self):
        slow = _epoch(5, 0.0)
        silent = {k: v for k, v in _epoch(5, 1.0).items() if k != "paceLambda"}
        fast = _epoch(5, 5.0)
        for records in ([slow, silent], [silent, slow], [fast, silent], [silent, fast]):
            with pytest.raises(PacingError):
                effective_lambda(select_epoch(records, at_time=T0 + HOUR), default_lambda=0.1)
        # Alone, or given twice, it reads with the caller's default as before.
        for records, accepted in (
            ([silent], None),
            ([silent, dict(silent)], None),
            ([silent], silent),
        ):
            chosen = select_epoch(records, at_time=T0 + HOUR, last_accepted=accepted)
            assert effective_lambda(chosen, default_lambda=0.1) == 0.1

    def test_a_class_rate_that_cannot_be_read_keeps_the_refusal_for_that_class(self):
        slow = _epoch(5, 0.0)
        for bad_rate in ("x", "9", -1, True, 10**400, None):
            partly = dict(_epoch(5, 0.01), classOverrides={pace_mod.CLASS_IRREVERSIBLE: bad_rate})
            with pytest.raises(PacingError):
                effective_lambda(partly, consequence_class=pace_mod.CLASS_IRREVERSIBLE)
            for records in ([slow, partly], [partly, slow]):
                chosen = select_epoch(records, at_time=T0 + HOUR)
                with pytest.raises(PacingError):
                    effective_lambda(chosen, consequence_class=pace_mod.CLASS_IRREVERSIBLE)
                # The classes that every record states are still read.
                for name in pace_mod.CONSEQUENCE_ORDER[:3]:
                    assert effective_lambda(chosen, consequence_class=name) == 0.01
        unreadable = dict(slow, paceLambda="0")
        with pytest.raises(PacingError):
            effective_lambda(select_epoch([unreadable, dict(unreadable)], at_time=T0 + HOUR))

    def test_a_saved_record_that_cannot_be_read_is_refused(self):
        for saved in ({"epoch": "5"}, {"epoch": True}, "epoch 5", [5]):
            with pytest.raises(PacingError):
                select_epoch([_epoch(1, 0.0)], at_time=T0 + HOUR, last_accepted=saved)
        assert select_epoch([_epoch(1, 0.0)], at_time=T0 + HOUR, last_accepted=None)

    @pytest.mark.parametrize("empty", [{}, [], "", 0, 0.0, False])
    def test_an_empty_saved_record_is_refused_and_keeps_no_older_epoch(self, empty):
        # A saved record that came back empty must not let an older epoch in.
        with pytest.raises(PacingError):
            select_epoch([_epoch(1, 0.0)], at_time=T0 + HOUR, last_accepted=empty)
        with pytest.raises(PacingError):
            select_epoch([], at_time=T0 + HOUR, last_accepted=empty)

    def test_a_grant_has_no_standing_before_its_start(self):
        def standing(at_time):
            return pace_mod.effective_standing(
                anchored_at=T0, initial_standing=1.0, pace_lambda=0.0, at_time=at_time
            )

        assert standing(T0 - timedelta(seconds=1)) == 0.0
        assert standing(T0) == 1.0
        assert standing(T0 + HOUR) == 1.0
        assert pace_mod.permitted_classes(standing(T0 - HOUR)) == []

    def test_a_load_is_refused_before_its_authorization_starts(self):
        holder_kp, holder = identity("holder.example.org")
        tensors = [("w", b"\x01" * 64)]
        record = load_authorization(
            weight_identifier=identifier_for(tensors),
            envelope={"maxConsequenceClass": pace_mod.CLASS_IRREVERSIBLE},
            decay_lambda=0.0,
            anchored_at=T0,
        )

        def decide(at_time, **options):
            return check_load(
                record=record,
                endorsements=[endorse_authorization(holder, record)],
                policy=pace_mod.QuorumPolicy(holders=(holder.get_did(),), minimum=1),
                holder_public_keys={holder.get_did(): holder_kp.public_key_jwk},
                tensors=tensors,
                deployment_class=pace_mod.CLASS_ROUTINE,
                at_time=at_time,
                **options,
            )

        early = decide(T0 - HOUR)
        assert early.admitted is False
        assert early.reasons == [load_mod.REASON_NOT_YET_ANCHORED]
        assert (early.standing, early.envelope) == (0.0, {})
        assert decide(T0).admitted is True
        # A table of the caller's own that lets a class in at no standing at all.
        open_table = dict(pace_mod.DEFAULT_THRESHOLDS, routine=0.0)
        for moment in (T0 - timedelta(seconds=1), T0 - HOUR, T0 - timedelta(days=365)):
            decision = decide(moment, thresholds=open_table)
            assert decision.admitted is False, moment
            assert decision.reasons == [load_mod.REASON_NOT_YET_ANCHORED]
        assert decide(T0, thresholds=open_table).admitted is True
        with pytest.raises(ProtocolTimeError):
            decide(datetime(2026, 9, 1))

    def test_an_observation_from_far_in_the_future_counts_as_stale(self):
        record = _epoch(3, 0.001)
        options = dict(max_age_seconds=600, stale_lambda=0.05, at_time=T0)
        assert effective_lambda(record, last_observed=T0 + HOUR, **options) == 0.05
        for seen in (T0, T0 + timedelta(seconds=2)):
            assert effective_lambda(record, last_observed=seen, **options) == 0.001


# ---------------------------------------------------------------------------
# Human distance
# ---------------------------------------------------------------------------


def _graph(edges, human=()):
    """A graph with one authorship per artifact; the signatures are not the point here."""
    graph = AuthorshipGraph()
    for artifact, parents in edges.items():
        author_class = recursion_mod.CLASS_AUTONOMOUS
        custody = recursion_mod.CUSTODY_SOFTWARE
        if artifact in human:
            author_class = recursion_mod.CLASS_HUMAN
            custody = recursion_mod.CUSTODY_HUMAN_PRESENCE
        graph.authorships[artifact] = {
            "credentialSubject": {
                "id": artifact,
                "authorClass": author_class,
                "custodyClass": custody,
                "derivedFrom": list(parents),
            }
        }
    return graph


class TestHumanDistance:
    def test_a_very_long_chain_is_measured(self):
        length = 50_000
        edges = {"a%d" % i: ["a%d" % (i - 1)] for i in range(1, length)}
        edges["a0"] = []
        graph = _graph(edges, human=("a0",))
        assert graph.human_distance("a%d" % (length - 1)) == length
        orphan = _graph(edges)
        assert orphan.human_distance("a%d" % (length - 1)) == recursion_mod.UNBOUNDED

    def test_a_signed_chain_past_the_recursion_limit_is_measured(self):
        keypair, agent = identity("agent.example.com")
        graph = AuthorshipGraph()
        before = sys.getrecursionlimit()
        links = 200
        for index in range(links):
            graph.add_authorship(
                authorship_credential(
                    agent,
                    artifact_digest="u%d" % index,
                    author_class=recursion_mod.CLASS_AUTONOMOUS,
                    derived_from=["u%d" % (index - 1)] if index else None,
                ),
                keypair.public_key_jwk,
            )
        frame, depth = sys._getframe(), 0
        while frame is not None:
            frame, depth = frame.f_back, depth + 1
        sys.setrecursionlimit(depth + 60)
        try:
            measured = graph.human_distance("u%d" % (links - 1))
        finally:
            sys.setrecursionlimit(before)
        assert measured == recursion_mod.UNBOUNDED

    def test_the_order_of_the_parents_does_not_change_the_distance(self):
        links = {"x": ["a", "b"], "a": ["b", "c"], "b": ["a", "d"], "c": ["h"], "d": ["c"], "h": []}
        answers = set()
        for seed in range(20):
            rng = random.Random(seed)
            edges = {name: rng.sample(parents, len(parents)) for name, parents in links.items()}
            graph = _graph(edges, human=("h",))
            answers.add(graph.human_distance("x"))
        assert answers == {4.0}  # x, a, c, h

    def test_random_graphs_give_the_shortest_path(self):
        for seed in range(60):
            rng = random.Random(seed)
            names = ["n%d" % i for i in range(12)]
            edges = {name: rng.sample(names, rng.randint(0, 3)) for name in names}
            human = set(rng.sample(names, 2))
            best = {name: (1.0 if name in human else recursion_mod.UNBOUNDED) for name in names}
            for _ in names:
                for name in names:
                    if name not in human and edges[name]:
                        best[name] = min(best[name], 1 + min(best[p] for p in edges[name]))
            graph = _graph(edges, human=human)
            assert graph.distances(names) == best


# ---------------------------------------------------------------------------
# Disclosure
# ---------------------------------------------------------------------------


class TestEqualValues:
    A, B, C = "did:web:lab-a.example.com", "did:web:lab-b.example.com", "did:web:lab-c.example.com"

    def _answer(self, predicate, revealed):
        _, convenor = identity("convenor.example.org")
        descriptor = open_round(
            convenor,
            round_id="r",
            participants=[self.A, self.B, self.C],
            schema={"m": "x"},
            closing_index=5,
            reveal_index=9,
            predicate=predicate,
        )
        state = disclosure_mod.RoundState(round_id="r", revealed=dict(revealed))
        return evaluate_predicate(descriptor, state)

    def _answer_at(self, predicate, revealed, threshold):
        _, convenor = identity("convenor.example.org")
        descriptor = open_round(
            convenor,
            round_id="r",
            participants=[self.A, self.B, self.C],
            schema={"m": "x"},
            closing_index=5,
            reveal_index=9,
            predicate=predicate,
        )
        state = disclosure_mod.RoundState(round_id="r", revealed=dict(revealed))
        return evaluate_predicate(descriptor, state, threshold=threshold)

    def test_a_shared_maximum_names_no_leader(self):
        reveals = [(self.A, 7.0), (self.B, 7.0), (self.C, 1.0)]
        for order in (reveals, reveals[::-1]):
            answer = self._answer(disclosure_mod.PREDICATE_MAXIMUM, order)
            assert answer == {
                "predicate": "maximum",
                "result": None,
                "value": 7.0,
                "tied": [self.A, self.B],
            }

    def test_a_single_maximum_reads_as_before(self):
        reveals = [(self.A, 7.0), (self.B, 8.0), (self.C, 7.0)]
        assert self._answer(disclosure_mod.PREDICATE_MAXIMUM, reveals) == {
            "predicate": "maximum",
            "result": self.B,
            "value": 8.0,
        }

    def test_an_ordering_says_which_places_are_shared(self):
        reveals = [(self.C, 7.0), (self.B, 1.0), (self.A, 7.0)]
        for order in (reveals, reveals[::-1]):
            answer = self._answer(disclosure_mod.PREDICATE_ORDERING, order)
            assert answer == {
                "predicate": "ordering",
                "result": [self.A, self.C, self.B],
                "gaps": [0.0, 6.0],
                "tied": [[self.A, self.C]],
            }

    def test_every_predicate_has_one_meaning_of_equal(self):
        """0.1 + 0.2 is not 0.3 to the last digit, and it is the same value."""
        reveals = [(self.A, 0.1 + 0.2), (self.B, 0.3), (self.C, 0.1)]
        for order in (reveals, reveals[::-1]):
            pair = [reveal for reveal in order if reveal[0] != self.C]
            assert self._answer(disclosure_mod.PREDICATE_EQUALITY, pair)["result"] is True
            highest = self._answer(disclosure_mod.PREDICATE_MAXIMUM, order)
            assert (highest["result"], highest["tied"]) == (None, [self.A, self.B])
            ordering = self._answer(disclosure_mod.PREDICATE_ORDERING, order)
            assert ordering["result"] == [self.A, self.B, self.C]
            assert ordering["tied"] == [[self.A, self.B]]
            assert ordering["gaps"][0] == 0.0 and ordering["gaps"][1] == pytest.approx(0.2)
        for threshold in (0.3, 0.1 + 0.2):
            answer = self._answer_at(
                disclosure_mod.PREDICATE_THRESHOLD, [(self.A, 0.3), (self.B, 0.1 + 0.2)], threshold
            )
            assert answer["result"] == [self.A, self.B]
        apart = [(self.A, 0.3 + 1e-9), (self.B, 0.3)]
        assert self._answer(disclosure_mod.PREDICATE_EQUALITY, apart)["result"] is False
        assert self._answer(disclosure_mod.PREDICATE_MAXIMUM, apart)["result"] == self.A
        assert "tied" not in self._answer(disclosure_mod.PREDICATE_ORDERING, apart)

    def test_an_ordering_with_no_shared_place_reads_as_before(self):
        reveals = [(self.C, 3.0), (self.B, 1.0), (self.A, 2.0)]
        assert self._answer(disclosure_mod.PREDICATE_ORDERING, reveals) == {
            "predicate": "ordering",
            "result": [self.C, self.A, self.B],
            "gaps": [1.0, 1.0],
        }


# ---------------------------------------------------------------------------
# Sign of life
# ---------------------------------------------------------------------------


class TestSignOfLife:
    def _concern(self):
        return concern_object(
            subject_descriptor="lab-x",
            statement="s",
            release_conditions=[dissent_mod.RELEASE_LIVENESS_LAPSE],
            max_gap_seconds=86400,
        )

    def test_a_new_chain_has_not_lapsed(self):
        chain = LivenessChain()
        assert chain.lapsed(1) is False
        assert evaluate_release(self._concern(), liveness=chain, at_time=T0) == (False, [])

    def test_a_restored_chain_lapses_on_time(self):
        chain = LivenessChain()
        first, second, third = (bytes([n]) * 32 for n in range(3))
        assert chain.pulse(first, second, at_time=T0)
        restored = LivenessChain(commitment=chain.commitment, last_seen=chain.last_seen)
        early, late = T0 + timedelta(hours=23), T0 + timedelta(hours=25)
        assert evaluate_release(self._concern(), liveness=restored, at_time=early)[0] is False
        assert evaluate_release(self._concern(), liveness=restored, at_time=late)[0] is True
        assert restored.pulse(third, first) is False
        assert restored.pulse(second, third, at_time=late)
        assert evaluate_release(self._concern(), liveness=restored, at_time=late)[0] is False

    def test_a_chain_can_start_counting_at_registration(self):
        chain = LivenessChain(last_seen=T0)
        assert chain.lapsed(86400, at_time=T0 + timedelta(days=2)) is True

    def test_a_pulse_never_makes_the_author_look_silent_for_longer(self):
        chain = LivenessChain()
        first, second, third = (bytes([n]) * 32 for n in range(3))
        chain.pulse(first, second, at_time=T0)
        chain.pulse(second, third, at_time=T0 - timedelta(days=365))
        assert chain.lapsed(86400, at_time=T0 + HOUR) is False

    def test_a_time_that_cannot_be_compared_changes_nothing(self):
        chain = LivenessChain()
        first, second, third = (bytes([n]) * 32 for n in range(3))
        assert chain.pulse(first, second, at_time=T0)
        before = (chain.commitment, chain.last_seen)
        for moment in (datetime(2026, 9, 2), "2026-09-02T00:00:00Z", 1788220800):
            with pytest.raises(PacingError):
                chain.pulse(second, third, at_time=moment)
            assert (chain.commitment, chain.last_seen) == before
            with pytest.raises(PacingError):
                chain.lapsed(60, at_time=moment)
            with pytest.raises(PacingError):
                LivenessChain().lapsed(60, at_time=moment)
        # The same reveal still works with a real time.
        assert chain.pulse(second, third, at_time=T0 + HOUR)

    def test_a_sign_of_life_is_not_dated_ahead_of_the_clock(self):
        """One time far ahead would keep the chain from ever lapsing."""
        chain = LivenessChain()
        first, second, third = (bytes([n]) * 32 for n in range(3))
        now = datetime.now(timezone.utc)
        assert chain.pulse(first, second, at_time=now - HOUR)
        before = (chain.commitment, chain.last_seen)
        for ahead in (timedelta(days=36500), timedelta(days=1), timedelta(minutes=3)):
            with pytest.raises(PacingError):
                chain.pulse(second, third, at_time=now + ahead)
            assert (chain.commitment, chain.last_seen) == before
        assert chain.lapsed(60, at_time=now + timedelta(days=3650)) is True
        # A clock that differs a little is fine.
        assert chain.pulse(second, third, at_time=now + timedelta(seconds=60))

    def test_a_chain_does_not_start_ahead_of_the_clock(self):
        now = datetime.now(timezone.utc)
        for ahead in (timedelta(days=36500), timedelta(minutes=3)):
            with pytest.raises(PacingError):
                LivenessChain(last_seen=now + ahead)
            with pytest.raises(PacingError):
                LivenessChain(last_seen=(now + ahead).isoformat())
        assert LivenessChain(last_seen=now + timedelta(seconds=60)).lapsed(60) is False

    def test_a_saved_chain_comes_back_from_text(self):
        chain = LivenessChain()
        first, second, third = (bytes([n]) * 32 for n in range(3))
        seen = T0 + timedelta(microseconds=250000)
        assert chain.pulse(first, second, at_time=seen)
        saved = json.loads(
            json.dumps({"commitment": chain.commitment, "last_seen": chain.last_seen.isoformat()})
        )
        restored = LivenessChain(**saved)
        assert restored == chain and restored.last_seen == seen
        assert restored.lapsed(86400, at_time=T0 + timedelta(hours=25)) is True
        assert restored.pulse(third, first) is False
        assert restored.pulse(second, third, at_time=T0 + HOUR)
        assert LivenessChain(last_seen="2026-01-01T00:00:00Z").lapsed(10) is True
        for last_seen in (
            "yesterday",
            "2026-01-01",
            datetime(2026, 1, 1),
            5,
            ["2026-01-01T00:00:00Z"],
        ):
            with pytest.raises(PacingError):
                LivenessChain(last_seen=last_seen)
        with pytest.raises(PacingError):
            LivenessChain(commitment=5)


# ---------------------------------------------------------------------------
# Oversight receipts
# ---------------------------------------------------------------------------


class TestSpentReceipts:
    def _support(self, ledger, measure=10):
        reviewer_kp, reviewer = identity("reviewer.example.org")
        receipt = oversight_receipt(
            reviewer,
            work_class=oversight_mod.WORK_INTERPRETABILITY,
            measure=measure,
            period="P1",
            artifact_digests=["uART"],
            nonce="n1",
        )
        return lambda book=ledger: accumulate(
            [receipt],
            step_artifacts=["uART"],
            period="P1",
            public_keys={reviewer.get_did(): reviewer_kp.public_key_jwk},
            ledger=book,
        )

    @pytest.mark.parametrize("pause", [0, 0.0005])
    def test_steps_that_ask_together_spend_a_receipt_once(self, busy_threads, pause):
        class SlowLedger(NonceLedger):
            def spend(self, nonce, amount):
                time.sleep(pause)
                super().spend(nonce, amount)

        _, operator = identity("operator.example.com")
        book = SlowLedger()
        support = self._support(book)()
        granted = []

        def step(index):
            granted.append(
                authorize_step(
                    operator,
                    step_id="s%d" % index,
                    compute_measure=100,
                    accumulation=support,
                    ratio=0.1,
                    ledger=book,
                )
            )

        refused = run_together(step, 12)
        assert len(granted) == 1
        assert len(refused) == 11
        assert all(isinstance(exc, PacingError) for exc in refused)

    def _two_classes(self, book):
        reviewer_kp, reviewer = identity("reviewer.example.org")
        receipts = [
            oversight_receipt(
                reviewer,
                work_class=work_class,
                measure=10,
                period="P1",
                artifact_digests=["uART"],
                nonce=nonce,
            )
            for nonce, work_class in (
                ("n1", oversight_mod.WORK_INTERPRETABILITY),
                ("n2", oversight_mod.WORK_HUMAN_REVIEW),
            )
        ]
        return lambda: accumulate(
            receipts,
            step_artifacts=["uART"],
            period="P1",
            public_keys={reviewer.get_did(): reviewer_kp.public_key_jwk},
            ledger=book,
        )

    def test_a_class_floor_is_checked_against_what_is_left(self):
        """Two steps were prepared against the same receipt before either was authorized."""
        _, operator = identity("operator.example.com")
        book = NonceLedger()
        support = self._support(book)
        first, second = support(), support()
        assert first.total == second.total == 10.0
        floors = {oversight_mod.WORK_INTERPRETABILITY: 8.0}

        def step(name, accumulation, floors=floors):
            return authorize_step(
                operator,
                step_id=name,
                compute_measure=5,
                accumulation=accumulation,
                ratio=1.0,
                class_floors=floors,
                ledger=book,
            )["credentialSubject"]

        assert step("A", first)["oversightMeasure"] == 10.0
        with pytest.raises(PacingError, match="class_floor_not_met"):
            step("B", second)
        assert book.remaining == {oversight_mod.receipt_key(first.receipt_keys[0][:-3], "n1"): 5.0}
        # Without the floor the rest still covers the step, and the record says what was left.
        record = step("B", second, floors=None)
        assert record["oversightMeasure"] == 5.0
        assert record["oversightByClass"] == {oversight_mod.WORK_INTERPRETABILITY: 5.0}
        with pytest.raises(PacingError):
            step("C", second, floors=None)

    def test_the_record_names_only_the_receipts_that_still_back_it(self):
        _, operator = identity("operator.example.com")
        book = NonceLedger()
        support = self._two_classes(book)
        first, second = support(), support()

        def step(name, accumulation, measure):
            return authorize_step(
                operator,
                step_id=name,
                compute_measure=measure,
                accumulation=accumulation,
                ratio=1.0,
                class_floors={oversight_mod.WORK_HUMAN_REVIEW: 10.0},
                ledger=book,
            )["credentialSubject"]

        assert step("A", first, 10)["receipts"] == ["n1", "n2"]
        record = step("B", second, 4)
        assert record["receipts"] == ["n2"]
        assert record["oversightMeasure"] == 10.0
        assert record["oversightByClass"] == {oversight_mod.WORK_HUMAN_REVIEW: 10.0}
        with pytest.raises(PacingError, match="class_floor_not_met"):
            step("C", support(), 1)

    def test_an_accumulation_without_classes_meets_no_floor(self):
        _, operator = identity("operator.example.com")
        book = NonceLedger()
        made = self._support(book)()
        older = dataclasses.replace(made, classes={})
        options = dict(step_id="s", compute_measure=5, accumulation=older, ratio=1.0, ledger=book)
        with pytest.raises(PacingError, match="class_floor_not_met"):
            authorize_step(
                operator, class_floors={oversight_mod.WORK_INTERPRETABILITY: 1.0}, **options
            )
        assert book.remaining[made.receipt_keys[0]] == 10.0
        assert authorize_step(operator, **options)["credentialSubject"]["oversightMeasure"] == 10.0

    def test_a_ledger_class_without_a_lock_still_works(self):
        class PlainLedger:
            def __init__(self):
                self.remaining, self.consumed = {}, set()

            def register(self, nonce, measure):
                self.remaining.setdefault(nonce, measure)

            def available(self, nonce, measure):
                return 0.0 if nonce in self.consumed else self.remaining.get(nonce, measure)

            def spend(self, nonce, amount):
                self.remaining[nonce] -= amount

        _, operator = identity("operator.example.com")
        book = PlainLedger()
        authorize_step(
            operator,
            step_id="s",
            compute_measure=40,
            accumulation=self._support(book)(),
            ratio=0.1,
            ledger=book,
        )
        assert list(book.remaining.values()) == [6.0]

    def test_parts_spent_together_are_all_counted(self, busy_threads):
        book = NonceLedger()
        book.register("k", 1000.0)
        assert run_together(lambda index: [book.spend("k", 1.0) for _ in range(25)], 20) == []
        assert book.available("k", 1000.0) == 500.0

    def test_a_saved_ledger_remembers_what_was_spent(self):
        _, operator = identity("operator.example.com")
        book = NonceLedger()
        support = self._support(book)
        authorize_step(
            operator,
            step_id="s1",
            compute_measure=100,
            accumulation=support(),
            ratio=0.1,
            ledger=book,
        )
        saved = dataclasses.asdict(book)
        restored = NonceLedger(**saved)
        assert support(restored).skipped == [oversight_mod.REASON_RECEIPT_CONSUMED]
        for twin in (copy.deepcopy(book), pickle.loads(pickle.dumps(book))):
            assert support(twin).total == 0.0

    def test_a_ledger_saved_as_json_can_be_loaded_again(self):
        book = NonceLedger()
        book.register("k", 10.0)
        book.register("m", 4.0)
        book.spend("k", 10.0)
        saved = json.loads(
            json.dumps({"remaining": book.remaining, "consumed": sorted(book.consumed)})
        )
        restored = NonceLedger(**saved)
        assert restored == book
        assert restored.available("k", 10.0) == 0.0
        restored.spend("m", 4.0)
        assert restored.consumed == {"k", "m"}

    @pytest.mark.parametrize(
        "left", [-1.0, float("nan"), float("inf"), "10", None, True, [1], 10**400]
    )
    def test_a_saved_amount_that_cannot_be_read_is_refused(self, left):
        with pytest.raises(PacingError):
            NonceLedger(remaining={"k": left})

    @pytest.mark.parametrize(
        "consumed", ["abc", b"abc", "", 5, None, [5], ["k", None], {"k": 1.0, 2: 1}]
    )
    def test_spent_receipts_that_are_not_a_list_of_keys_are_refused(self, consumed):
        if consumed == "":
            consumed = "k"
        with pytest.raises(PacingError):
            NonceLedger(consumed=consumed)

    def test_saved_amounts_of_the_wrong_kind_are_refused(self):
        for remaining in ([("k", 1.0)], "k", 5, {5: 1.0}):
            with pytest.raises(PacingError):
                NonceLedger(remaining=remaining)

    def test_a_saved_amount_never_counts_for_more_than_the_receipt(self):
        book = NonceLedger(remaining={"k": 500.0})
        assert book.available("k", 5.0) == 5.0
        book.register("k", 5.0)
        assert book.remaining == {"k": 5.0}
        _, operator = identity("operator.example.com")
        probe = NonceLedger()
        key = self._support(probe)().receipt_keys[0]
        padded = NonceLedger(remaining={key: 500.0})
        support = self._support(padded)()
        assert support.total == 10.0
        with pytest.raises(PacingError):
            authorize_step(
                operator,
                step_id="s",
                compute_measure=11,
                accumulation=support,
                ratio=1.0,
                ledger=padded,
            )
        assert padded.remaining == {key: 10.0}

    def test_only_a_real_amount_can_be_spent(self):
        book = NonceLedger()
        book.register("k", 10.0)
        for amount in (-1.0, float("nan"), float("inf"), 10**400, "1", None, True):
            with pytest.raises(PacingError):
                book.spend("k", amount)
        assert book.available("k", 10.0) == 10.0
