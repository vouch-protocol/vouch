"""
Adversarial regression tests for the Pacing Profile verifier hardening.

Each test replays an attack that the verifier used to accept and checks that it
is now refused. The tests are grouped by the check they exercise.
"""

import secrets
import time
from datetime import datetime, timedelta, timezone

import pytest

from vouch import Signer, generate_identity
from vouch.profiles.pacing import (
    ORDERING_ASSERTED,
    ORDERING_OBSERVED,
    ORDERING_PROVEN,
    AdmissionController,
    NonceLedger,
    PacingError,
    PeriodAccounting,
    QuorumPolicy,
    RestraintPolicy,
    Threshold,
    TrustedLog,
    accumulate,
    attest_restraint,
    authorize_step,
    build_census,
    build_openings,
    chain_census,
    check_admission,
    check_advancement,
    check_load,
    check_ordering,
    check_results,
    collect_round,
    commit_measurement,
    commit_policy,
    compute_mandate,
    concern_object,
    decide_admission,
    declared_ledger,
    decommission_device,
    effective_lambda,
    endorse_authorization,
    enroll_device,
    escrow_keypair,
    evaluate_release,
    identifier_for,
    issue_execution,
    load_authorization,
    log_evidence,
    measurement_record,
    open_round,
    oversight_receipt,
    pace_epoch,
    publish_policy,
    publish_results,
    reconcile,
    register_concern,
    register_step,
    reveal_measurement,
    select_epoch,
    verify_amendment_chain,
    verify_restraint,
    work_record,
    workload_commitment,
)
from vouch.profiles.pacing import _pedersen as pedersen
from vouch.profiles.pacing import census as census_mod
from vouch.profiles.pacing import custody as custody_mod
from vouch.profiles.pacing import disclosure as disclosure_mod
from vouch.profiles.pacing import dissent as dissent_mod
from vouch.profiles.pacing import fuse as fuse_mod
from vouch.profiles.pacing import load_auth as load_mod
from vouch.profiles.pacing import ordering as ordering_mod
from vouch.profiles.pacing import oversight as oversight_mod
from vouch.profiles.pacing import pace as pace_mod
from vouch.profiles.pacing import prereg as prereg_mod
from vouch.profiles.pacing import redline as redline_mod
from vouch.profiles.pacing import restraint as restraint_mod
from vouch.profiles.pacing._common import base_credential
from vouch.accountability.transparency import TransparencyLog, sign_tree_head

PERIOD = "2026-Q3"


def identity(domain):
    """A fresh keypair and Signer for a test principal."""
    keypair = generate_identity(domain=domain)
    return keypair, Signer(private_key=keypair.private_key_jwk, did=keypair.did)


class Ledger:
    """A transparency log plus its signer, for building proven positions."""

    def __init__(self):
        self.keypair, self.signer = identity("log.example.org")
        self.log = TransparencyLog()
        self.entries = []

    def append(self, record):
        self.entries.append(record)
        return self.log.append(record)

    def filler(self, count):
        for _ in range(count):
            self.append(secrets.token_bytes(32).hex())

    def head(self, timestamp=None):
        return sign_tree_head(
            self.signer, self.log, log_id=self.signer.get_did(), timestamp=timestamp
        )

    def trusted(self, head=None):
        return TrustedLog(
            public_key=self.keypair.public_key_jwk, log_id=self.signer.get_did(), head=head
        )

    def evidence(self, index, head):
        return log_evidence(self.log, index, head)


def bound_seed(accounting, device_keys, verifier_seed=None):
    """Commit a one-time seed, log the period's records, fix the head, derive the sample seed."""
    verifier_seed = verifier_seed or restraint_mod.new_sample_seed()
    ledger = Ledger()
    entries = [restraint_mod.seed_commitment(verifier_seed, period=accounting.period)]
    entries += list(accounting.records.values()) + list(accounting.absences.values())
    entries.append(restraint_mod.seed_reveal(verifier_seed, period=accounting.period))
    for entry in entries:
        ledger.append(entry)
    head = ledger.head()
    seed = restraint_mod.sample_seed_for(
        verifier_seed,
        period=accounting.period,
        period_root=accounting.period_root(),
    )
    bound = dict(
        sample_seed=verifier_seed,
        log=ledger.trusted(head),
        log_entries=entries,
        device_public_keys=device_keys,
    )
    return bound, seed


# ---------------------------------------------------------------------------
# Restraint: verifier policy, total opening, magnitude cap
# ---------------------------------------------------------------------------


class TestRestraintPolicy:
    def _fleet(self, magnitudes):
        operator_kp, operator = identity("operator.example.com")
        devices = [identity("dev%d.example.com" % index) for index in range(len(magnitudes))]
        enrollments = [
            enroll_device(
                operator,
                device_did=signer.get_did(),
                device_id="s%d" % index,
                hardware_attestation={"q": index},
            )
            for index, (_, signer) in enumerate(devices)
        ]
        census, reasons = build_census(
            operator.get_did(), enrollments, {operator.get_did(): operator_kp.public_key_jwk}
        )
        assert reasons == []
        handles = [workload_commitment("run-%d" % index, b"s" * 16) for index in range(2)]
        accounting = PeriodAccounting(census=census, period=PERIOD)
        per_record = {}
        for index, ((keypair, signer), magnitude) in enumerate(zip(devices, magnitudes)):
            record, blinding = work_record(
                signer,
                census_commitment=census.commitment_digest,
                period=PERIOD,
                workload=handles[index % 2],
                magnitude=magnitude,
            )
            assert accounting.add_record(record, keypair.public_key_jwk)
            per_record[signer.get_did()] = (magnitude, blinding)
        self.device_keys = {signer.get_did(): keypair.public_key_jwk for keypair, signer in devices}
        return operator_kp, operator, accounting, per_record

    def _signed(self, operator, accounting, **extra):
        """An attestation the operator signs by hand, outside attest_restraint."""
        subject = {
            "id": operator.get_did(),
            "period": accounting.period,
            "censusCommitment": accounting.census.commitment_digest,
            "censusCardinality": accounting.census.cardinality,
            "periodRoot": accounting.period_root(),
            "recordCount": len(accounting.records),
            "absenceCount": len(accounting.absences),
        }
        subject.update(extra)
        return base_credential(operator, restraint_mod.RESTRAINT_TYPE, subject)

    def test_a_sampled_attestation_that_opens_nothing_is_refused(self):
        operator_kp, operator, accounting, _ = self._fleet([5000, 4000])
        bound, seed = bound_seed(accounting, self.device_keys)
        forged = self._signed(
            operator,
            accounting,
            ceiling=100,
            quota=100,
            disclosureMode=restraint_mod.MODE_SAMPLED,
            seedRoot=seed,
            sampleSize=0,
            openings=[],
        )
        reasons = verify_restraint(forged, operator_kp.public_key_jwk, accounting, **bound)
        assert restraint_mod.REASON_SAMPLE_TOO_SMALL in reasons
        assert restraint_mod.REASON_BAD_TOTAL_OPENING in reasons

    def test_attest_refuses_an_empty_sample(self):
        _, operator, accounting, per_record = self._fleet([10, 20])
        with pytest.raises(PacingError):
            attest_restraint(
                operator,
                accounting,
                ceiling=100,
                quota=100,
                mode=restraint_mod.MODE_SAMPLED,
                seed_root="uroot",
                sample_size=0,
                openings=build_openings(accounting, per_record),
            )

    def test_the_quota_is_checked_by_opening_the_total_in_sampled_mode(self):
        operator_kp, operator, accounting, per_record = self._fleet([5000, 4000, 10, 10])
        openings = build_openings(accounting, per_record)
        attestation = attest_restraint(
            operator,
            accounting,
            ceiling=10_000,
            quota=100,
            mode=restraint_mod.MODE_SAMPLED,
            seed_root="uroot",
            sample_size=1,
            openings=openings,
        )
        reasons = verify_restraint(
            attestation,
            operator_kp.public_key_jwk,
            accounting,
            sample_seed=restraint_mod.new_sample_seed(),
        )
        assert restraint_mod.REASON_QUOTA_EXCEEDED in reasons

    def test_a_total_opening_that_lies_is_refused(self):
        operator_kp, operator, accounting, per_record = self._fleet([50, 40])
        openings = build_openings(accounting, per_record)
        magnitude = sum(value for value, _ in openings.values())
        blinding = pedersen.aggregate_blindings(blind for _, blind in openings.values())
        attestation = attest_restraint(
            operator,
            accounting,
            ceiling=100,
            quota=60,
            openings=openings,
            total_opening=(magnitude - 50, blinding),
        )
        reasons = verify_restraint(attestation, operator_kp.public_key_jwk, accounting)
        assert restraint_mod.REASON_BAD_TOTAL_OPENING in reasons

    def test_the_verifier_policy_sets_modes_and_sample_size(self):
        operator_kp, operator, accounting, per_record = self._fleet([10, 20, 30, 40])
        bound, seed = bound_seed(accounting, self.device_keys)
        attestation = attest_restraint(
            operator,
            accounting,
            ceiling=100,
            quota=1000,
            mode=restraint_mod.MODE_SAMPLED,
            seed_root=seed,
            sample_size=1,
            openings=build_openings(accounting, per_record),
        )
        half = RestraintPolicy(min_sample_fraction=0.5)
        assert (
            verify_restraint(
                attestation, operator_kp.public_key_jwk, accounting, policy=half, **bound
            )
            == []
        )
        # The default opens every workload.
        assert restraint_mod.REASON_SAMPLE_TOO_SMALL in verify_restraint(
            attestation, operator_kp.public_key_jwk, accounting, **bound
        )
        strict = RestraintPolicy(min_sample_size=2, min_sample_fraction=0.5)
        assert restraint_mod.REASON_SAMPLE_TOO_SMALL in verify_restraint(
            attestation, operator_kp.public_key_jwk, accounting, policy=strict, **bound
        )
        no_sampling = RestraintPolicy(allowed_modes=frozenset({restraint_mod.MODE_AGGREGATE_TOTAL}))
        assert restraint_mod.REASON_MODE_NOT_ALLOWED in verify_restraint(
            attestation, operator_kp.public_key_jwk, accounting, policy=no_sampling
        )
        with pytest.raises(PacingError):
            RestraintPolicy(min_sample_size=0)

    def test_a_wraparound_magnitude_cannot_be_committed(self):
        _, operator, accounting, _ = self._fleet([1])
        device_kp, device = identity("dev-x.example.com")
        with pytest.raises(PacingError):
            work_record(
                device,
                census_commitment=accounting.census.commitment_digest,
                period=PERIOD,
                workload=workload_commitment("x", b"s" * 16),
                magnitude=pedersen.Q - 1000,
            )
        with pytest.raises(PacingError):
            pedersen.commit(pedersen.Q - 1000, pedersen.random_blinding())
        with pytest.raises(PacingError):
            pedersen.commit(pedersen.MAX_MAGNITUDE, pedersen.random_blinding())
        assert pedersen.commit(pedersen.MAX_MAGNITUDE - 1, pedersen.random_blinding()) > 0

    def test_an_opening_beyond_what_the_records_could_sum_to_is_refused(self):
        blinding = pedersen.random_blinding()
        huge = pedersen.MAX_MAGNITUDE * 3
        commitment = pedersen._commit(huge, blinding)
        assert pedersen.verify_opening(commitment, huge, blinding, record_count=2) is False
        assert pedersen.verify_opening(commitment, huge, blinding, record_count=4) is True
        assert pedersen.verify_opening(commitment, True, blinding) is False


# ---------------------------------------------------------------------------
# Proven ordering: prereg, redline, disclosure
# ---------------------------------------------------------------------------


class TestPreRegistrationWindow:
    CONFIG = {"scale": "tier-3"}
    PLAN = {"evaluations": ["cyber"]}

    def _backdated(self, operator, peer, days=30, min_seconds=7 * 86400):
        now = datetime.now(timezone.utc)
        registration = register_step(
            operator,
            step_id="run-1",
            configuration=self.CONFIG,
            evaluation_plan=self.PLAN,
            min_seconds=min_seconds,
            objection_authorities=[peer.get_did()],
            opens_at=now - timedelta(days=days),
        )
        return now, registration

    def test_a_backdated_window_without_a_trusted_start_is_refused(self):
        operator_kp, operator = identity("operator.example.com")
        _, peer = identity("institute.example.org")
        now, registration = self._backdated(operator, peer)
        execution = issue_execution(operator, registration=registration, log_index=999999)
        assert (
            check_admission(execution, registration, self.CONFIG, operator_kp.public_key_jwk)
            == prereg_mod.REASON_ORDERING_UNPROVEN
        )

    def test_the_scheduler_first_seen_time_starts_the_window(self):
        operator_kp, operator = identity("operator.example.com")
        _, peer = identity("institute.example.org")
        now, registration = self._backdated(operator, peer)
        execution = issue_execution(operator, registration=registration)
        decision = decide_admission(
            execution,
            registration,
            self.CONFIG,
            operator_kp.public_key_jwk,
            first_seen=now,
            now=now + timedelta(minutes=1),
        )
        assert decision.reason == prereg_mod.REASON_WINDOW_NOT_ELAPSED
        assert decision.ordering == ORDERING_OBSERVED
        assert decision.window_opens_at >= now - timedelta(seconds=1)
        later = decide_admission(
            execution,
            registration,
            self.CONFIG,
            operator_kp.public_key_jwk,
            first_seen=now,
            now=now + timedelta(days=8),
        )
        assert later.admitted is True

    @pytest.mark.parametrize(
        "bad",
        [10**20 + 1, 2**64, float("nan"), float("inf"), object()],
        ids=["wide", "two-to-64", "nan", "inf", "object"],
    )
    def test_a_submitted_value_with_no_exact_form_is_a_mismatch(self, bad):
        operator_kp, operator = identity("operator.example.com")
        _, peer = identity("institute.example.org")
        now, registration = self._backdated(operator, peer)
        execution = issue_execution(operator, registration=registration)
        decision = decide_admission(
            execution,
            registration,
            {"scale": bad},
            operator_kp.public_key_jwk,
            first_seen=now,
            now=now + timedelta(days=8),
        )
        assert decision.admitted is False
        assert decision.reason == prereg_mod.REASON_CONFIG_MISMATCH
        assert (
            check_admission(
                execution,
                registration,
                {"scale": bad},
                operator_kp.public_key_jwk,
                first_seen=now,
                now=now + timedelta(days=8),
            )
            == prereg_mod.REASON_CONFIG_MISMATCH
        )

    def test_asserted_dates_never_rest_on_opens_at_alone(self):
        operator_kp, operator = identity("operator.example.com")
        _, peer = identity("institute.example.org")
        now, registration = self._backdated(operator, peer)
        execution = issue_execution(operator, registration=registration)
        decision = decide_admission(
            execution,
            registration,
            self.CONFIG,
            operator_kp.public_key_jwk,
            allow_asserted_ordering=True,
            now=now + timedelta(minutes=1),
        )
        assert decision.ordering == ORDERING_ASSERTED
        assert decision.reason == prereg_mod.REASON_WINDOW_NOT_ELAPSED

    def test_log_inclusion_time_starts_the_window(self):
        operator_kp, operator = identity("operator.example.com")
        _, peer = identity("institute.example.org")
        now, registration = self._backdated(operator, peer)
        ledger = Ledger()
        ledger.filler(3)
        index = ledger.append(registration)
        head = ledger.head(timestamp=now + timedelta(hours=1))
        evidence = ledger.evidence(index, head)
        execution = issue_execution(operator, registration=registration, log_index=index)
        early = decide_admission(
            execution,
            registration,
            self.CONFIG,
            operator_kp.public_key_jwk,
            log=ledger.trusted(head),
            registration_evidence=evidence,
            now=now + timedelta(days=7),
        )
        assert early.ordering == ORDERING_PROVEN
        assert early.reason == prereg_mod.REASON_WINDOW_NOT_ELAPSED
        assert (
            check_admission(
                execution,
                registration,
                self.CONFIG,
                operator_kp.public_key_jwk,
                log=ledger.trusted(head),
                registration_evidence=evidence,
                now=now + timedelta(days=7, hours=2),
            )
            is None
        )

    def test_log_evidence_must_be_genuine_and_match_the_claimed_index(self):
        operator_kp, operator = identity("operator.example.com")
        _, peer = identity("institute.example.org")
        now, registration = self._backdated(operator, peer)
        ledger = Ledger()
        index = ledger.append(registration)
        head = ledger.head()
        evidence = ledger.evidence(index, head)
        wrong_index = issue_execution(operator, registration=registration, log_index=index + 5)
        assert (
            check_admission(
                wrong_index,
                registration,
                self.CONFIG,
                operator_kp.public_key_jwk,
                log=ledger.trusted(head),
                registration_evidence=evidence,
                now=now + timedelta(days=30),
            )
            == prereg_mod.REASON_LOG_ORDER
        )
        execution = issue_execution(operator, registration=registration)
        rogue = Ledger()
        rogue.append(registration)
        forged = rogue.evidence(0, rogue.head(timestamp=now - timedelta(days=60)))
        assert (
            check_admission(
                execution,
                registration,
                self.CONFIG,
                operator_kp.public_key_jwk,
                log=ledger.trusted(head),
                registration_evidence=forged,
                now=now + timedelta(days=30),
            )
            == prereg_mod.REASON_LOG_EVIDENCE_INVALID
        )

    def test_the_scheduler_minimum_window_applies(self):
        operator_kp, operator = identity("operator.example.com")
        _, peer = identity("institute.example.org")
        now, registration = self._backdated(operator, peer, days=0, min_seconds=1)
        execution = issue_execution(operator, registration=registration)
        assert (
            check_admission(
                execution,
                registration,
                self.CONFIG,
                operator_kp.public_key_jwk,
                first_seen=now,
                now=now + timedelta(minutes=10),
                min_window_seconds=3600,
            )
            == prereg_mod.REASON_WINDOW_NOT_ELAPSED
        )


class TestPreRegistrationDigests:
    PLAN = {"evaluations": ["cyber"]}

    def test_cleartext_configuration_must_match_its_digest(self):
        operator_kp, operator = identity("operator.example.com")
        _, peer = identity("institute.example.org")
        now = datetime.now(timezone.utc)
        shown = {"scale": "tier-1-small"}
        real = {"scale": "tier-5-frontier"}
        registration = register_step(
            operator,
            step_id="run-2",
            configuration=shown,
            evaluation_plan=self.PLAN,
            min_seconds=1,
            objection_authorities=[peer.get_did()],
        )
        subject = dict(registration["credentialSubject"])
        subject["configurationDigest"] = {
            "algorithm": "sha-256-jcs",
            "digest": prereg_mod.configuration_digest(real),
        }
        forged = base_credential(operator, prereg_mod.REGISTRATION_TYPE, subject)
        execution = issue_execution(operator, registration=forged)
        assert (
            check_admission(
                execution,
                forged,
                real,
                operator_kp.public_key_jwk,
                first_seen=now,
                now=now + timedelta(hours=1),
            )
            == prereg_mod.REASON_CONFIG_MISMATCH
        )

    def test_cleartext_plan_must_match_its_digest(self):
        operator_kp, operator = identity("operator.example.com")
        _, peer = identity("institute.example.org")
        now = datetime.now(timezone.utc)
        config = {"scale": "tier-3"}
        registration = register_step(
            operator,
            step_id="run-3",
            configuration=config,
            evaluation_plan=self.PLAN,
            min_seconds=1,
            objection_authorities=[peer.get_did()],
        )
        subject = dict(registration["credentialSubject"])
        subject["evaluationPlan"] = {"evaluations": ["cyber", "bio"]}
        forged = base_credential(operator, prereg_mod.REGISTRATION_TYPE, subject)
        execution = issue_execution(operator, registration=forged)
        assert (
            check_admission(
                execution,
                forged,
                config,
                operator_kp.public_key_jwk,
                first_seen=now,
                now=now + timedelta(hours=1),
            )
            == prereg_mod.REASON_PLAN_MISMATCH
        )
        results = publish_results(operator, registration=forged, results={"cyber": 0.1, "bio": 0.2})
        assert check_results(results, forged, operator_kp.public_key_jwk) == [
            prereg_mod.REASON_PLAN_MISMATCH
        ]


class TestRedLineOrdering:
    def _records(self):
        operator_kp, operator = identity("operator.example.com")
        evaluator_kp, evaluator = identity("evaluator.example.org")
        measurement = measurement_record(
            evaluator, measurement="cyber-uplift", value=0.6, subject_of_measurement="model-x"
        )
        return operator_kp, operator, evaluator_kp, measurement

    def _relaxed(self, operator, **kwargs):
        policy = commit_policy([Threshold("cyber", "cyber-uplift", ">=", 0.95, "halt")])
        return publish_policy(operator, policy, **kwargs)

    def test_a_self_written_index_proves_nothing_without_a_log(self):
        operator_kp, operator = identity("operator.example.com")
        evaluator_kp, evaluator = identity("evaluator.example.org")
        measurement = measurement_record(
            evaluator,
            measurement="cyber-uplift",
            value=0.6,
            subject_of_measurement="model-x",
            log_index=500,
        )
        policy = self._relaxed(operator, log_index=3)
        refused = check_ordering(
            policy, measurement, operator_kp.public_key_jwk, evaluator_kp.public_key_jwk
        )
        assert refused == [ordering_mod.REASON_ORDERING_UNPROVEN]
        asserted = check_ordering(
            policy,
            measurement,
            operator_kp.public_key_jwk,
            evaluator_kp.public_key_jwk,
            policy_history=[policy],
            allow_asserted_ordering=True,
        )
        assert asserted == []
        assert asserted.ordering == ORDERING_ASSERTED

    def test_a_policy_logged_after_the_measurement_is_out_of_order(self):
        operator_kp, operator, evaluator_kp, measurement = self._records()
        ledger = Ledger()
        ledger.append(measurement)
        policy = self._relaxed(operator)
        ledger.append(policy)
        head = ledger.head()
        result = check_ordering(
            policy,
            measurement,
            operator_kp.public_key_jwk,
            evaluator_kp.public_key_jwk,
            log=ledger.trusted(head),
            log_entries=ledger.entries,
        )
        assert result == [redline_mod.REASON_ORDER_VIOLATION]
        assert result.ordering == ORDERING_PROVEN

    def test_a_backdated_claimed_index_contradicts_the_log(self):
        operator_kp, operator, evaluator_kp, measurement = self._records()
        ledger = Ledger()
        ledger.filler(4)
        ledger.append(measurement)
        policy = self._relaxed(operator, log_index=3)
        ledger.append(policy)
        head = ledger.head()
        assert check_ordering(
            policy,
            measurement,
            operator_kp.public_key_jwk,
            evaluator_kp.public_key_jwk,
            log=ledger.trusted(head),
            log_entries=ledger.entries,
        ) == [ordering_mod.REASON_LOG_INDEX_MISMATCH]

    def test_a_scan_from_another_log_or_without_the_record_is_refused(self):
        operator_kp, operator, evaluator_kp, measurement = self._records()
        policy = self._relaxed(operator)
        ledger = Ledger()
        ledger.append(policy)
        ledger.append(measurement)
        head = ledger.head()
        rogue = Ledger()
        rogue.filler(1)
        rogue.append(policy)
        rogue.append(measurement)
        assert check_ordering(
            policy,
            measurement,
            operator_kp.public_key_jwk,
            evaluator_kp.public_key_jwk,
            log=ledger.trusted(head),
            log_entries=rogue.entries,
        ) == [ordering_mod.REASON_LOG_SCAN_MISMATCH]
        assert check_ordering(
            policy,
            measurement,
            operator_kp.public_key_jwk,
            evaluator_kp.public_key_jwk,
            log=ledger.trusted(head),
        ) == [ordering_mod.REASON_LOG_SCAN_MISSING]
        other = Ledger()
        other.filler(1)
        other.append(measurement)
        other_head = other.head()
        assert check_ordering(
            policy,
            measurement,
            operator_kp.public_key_jwk,
            evaluator_kp.public_key_jwk,
            log=other.trusted(other_head),
            log_entries=other.entries,
        ) == [ordering_mod.REASON_LOG_EVIDENCE_INVALID]

    def test_an_amendment_chain_is_ordered_by_proven_index(self):
        keypair, operator = identity("operator.example.com")
        first = commit_policy([Threshold("cyber", "cyber-uplift", ">=", 0.40, "halt")])
        second = commit_policy([Threshold("cyber", "cyber-uplift", ">=", 0.35, "halt")])
        published_first = publish_policy(operator, first)
        published_second = publish_policy(operator, second, supersedes=first.root)
        ledger = Ledger()
        ledger.append(published_second)
        ledger.append(published_first)
        head = ledger.head()
        evidence = {
            ordering_mod.evidence_key(published_second): ledger.evidence(0, head),
            ordering_mod.evidence_key(published_first): ledger.evidence(1, head),
        }
        reasons = verify_amendment_chain(
            [published_first, published_second],
            keypair.public_key_jwk,
            log=ledger.trusted(head),
            evidence=evidence,
        )
        assert redline_mod.REASON_CHAIN_BROKEN in reasons
        assert verify_amendment_chain(
            [published_first, published_second], keypair.public_key_jwk
        ) == [ordering_mod.REASON_ORDERING_UNPROVEN]


class TestDisclosureOrdering:
    def _round(self):
        convenor_kp, convenor = identity("convenor.example.org")
        a_kp, a = identity("lab-a.example.com")
        b_kp, b = identity("lab-b.example.com")
        descriptor = open_round(
            convenor,
            round_id="r-1",
            participants=[a.get_did(), b.get_did()],
            schema={"m": "x"},
            closing_index=5,
            reveal_index=20,
            predicate=disclosure_mod.PREDICATE_MAXIMUM,
        )
        keys = {a.get_did(): a_kp.public_key_jwk, b.get_did(): b_kp.public_key_jwk}
        return convenor_kp, descriptor, a, b, keys

    def test_committing_after_a_rival_revealed_is_caught_by_the_log(self):
        convenor_kp, descriptor, a, b, keys = self._round()
        ledger = Ledger()
        ledger.filler(2)
        ca = commit_measurement(a, descriptor=descriptor, value=10.0, blinding=b"A" * 16)
        ledger.append(ca)
        ledger.filler(6 - ledger.log.size)
        ra = reveal_measurement(a, descriptor=descriptor, value=10.0, blinding=b"A" * 16)
        ledger.append(ra)
        # B reads A's reveal, then commits a value just above it and claims index 3.
        cb = commit_measurement(
            b, descriptor=descriptor, value=10.5, blinding=b"B" * 16, log_index=3
        )
        ledger.append(cb)
        rb = reveal_measurement(b, descriptor=descriptor, value=10.5, blinding=b"B" * 16)
        ledger.append(rb)
        head = ledger.head()
        evidence = {
            ordering_mod.evidence_key(record): ledger.evidence(index, head)
            for index, record in ((2, ca), (6, ra), (7, cb), (8, rb))
        }
        state = collect_round(
            descriptor,
            commitments=[ca, cb],
            reveals=[ra, rb],
            participant_public_keys=keys,
            convenor_public_key=convenor_kp.public_key_jwk,
            log=ledger.trusted(head),
            evidence=evidence,
        )
        assert state.ordering == ORDERING_PROVEN
        assert ordering_mod.REASON_LOG_INDEX_MISMATCH in state.reasons
        assert state.states[b.get_did()] == disclosure_mod.STATE_NOT_COMMITTED
        assert state.states[a.get_did()] == disclosure_mod.STATE_REVEALED
        assert disclosure_mod.evaluate_predicate(descriptor, state)["result"] == a.get_did()

    def test_a_late_commitment_without_a_claimed_index_is_late(self):
        convenor_kp, descriptor, a, b, keys = self._round()
        ledger = Ledger()
        ledger.filler(7)
        cb = commit_measurement(b, descriptor=descriptor, value=1.0, blinding=b"B" * 16)
        ledger.append(cb)
        head = ledger.head()
        state = collect_round(
            descriptor,
            commitments=[cb],
            reveals=[],
            participant_public_keys=keys,
            convenor_public_key=convenor_kp.public_key_jwk,
            log=ledger.trusted(head),
            evidence={ordering_mod.evidence_key(cb): ledger.evidence(7, head)},
        )
        assert disclosure_mod.REASON_LATE_COMMITMENT in state.reasons

    def test_the_round_is_not_collected_before_the_log_passes_closing(self):
        convenor_kp, descriptor, a, b, keys = self._round()
        ledger = Ledger()
        ca = commit_measurement(a, descriptor=descriptor, value=1.0, blinding=b"A" * 16)
        ledger.append(ca)
        head = ledger.head()
        state = collect_round(
            descriptor,
            commitments=[ca],
            reveals=[],
            participant_public_keys=keys,
            convenor_public_key=convenor_kp.public_key_jwk,
            log=ledger.trusted(head),
            evidence={ordering_mod.evidence_key(ca): ledger.evidence(0, head)},
            log_size=99,
        )
        assert state.reasons == [disclosure_mod.REASON_ROUND_NOT_CLOSED]
        assert state.states == {}

    def test_without_a_log_the_round_refuses_unless_asserted(self):
        convenor_kp, descriptor, a, b, keys = self._round()
        ca = commit_measurement(
            a, descriptor=descriptor, value=1.0, blinding=b"A" * 16, log_index=1
        )
        state = collect_round(
            descriptor,
            commitments=[ca],
            reveals=[],
            participant_public_keys=keys,
            convenor_public_key=convenor_kp.public_key_jwk,
            log_size=99,
        )
        assert state.reasons == [ordering_mod.REASON_ORDERING_UNPROVEN]
        asserted = collect_round(
            descriptor,
            commitments=[ca],
            reveals=[],
            participant_public_keys=keys,
            convenor_public_key=convenor_kp.public_key_jwk,
            log_size=99,
            allow_asserted_ordering=True,
        )
        assert asserted.ordering == ORDERING_ASSERTED
        assert asserted.states[a.get_did()] == disclosure_mod.STATE_UNREVEALED
        early = collect_round(
            descriptor,
            commitments=[ca],
            reveals=[],
            participant_public_keys=keys,
            convenor_public_key=convenor_kp.public_key_jwk,
            log_size=3,
            allow_asserted_ordering=True,
        )
        assert early.reasons == [disclosure_mod.REASON_ROUND_NOT_CLOSED]


# ---------------------------------------------------------------------------
# Oversight: duplicate receipts and weighted debit
# ---------------------------------------------------------------------------


class TestOversightReceipts:
    def _receipt(self, signer, nonce="n1", measure=10, independence="internal"):
        return oversight_receipt(
            signer,
            work_class=oversight_mod.WORK_INTERPRETABILITY,
            measure=measure,
            period="P1",
            artifact_digests=["uART"],
            nonce=nonce,
            independence=independence,
        )

    def test_one_receipt_presented_three_times_counts_once(self):
        reviewer_kp, reviewer = identity("reviewer.example.org")
        _, operator = identity("operator.example.com")
        receipt = self._receipt(reviewer)
        ledger = NonceLedger()
        accumulation = accumulate(
            [receipt, receipt, receipt],
            step_artifacts=["uART"],
            period="P1",
            public_keys={reviewer.get_did(): reviewer_kp.public_key_jwk},
            ledger=ledger,
        )
        assert accumulation.total == 10.0
        assert accumulation.receipts_used == ["n1"]
        assert accumulation.skipped.count(oversight_mod.REASON_DUPLICATE_RECEIPT) == 2
        with pytest.raises(PacingError):
            authorize_step(
                operator,
                step_id="s1",
                compute_measure=250,
                accumulation=accumulation,
                ratio=0.1,
                ledger=ledger,
            )

    def test_two_performers_may_share_a_nonce_without_colliding(self):
        first_kp, first = identity("r1.example.org")
        second_kp, second = identity("r2.example.org")
        ledger = NonceLedger()
        accumulation = accumulate(
            [self._receipt(first), self._receipt(second)],
            step_artifacts=["uART"],
            period="P1",
            public_keys={
                first.get_did(): first_kp.public_key_jwk,
                second.get_did(): second_kp.public_key_jwk,
            },
            ledger=ledger,
        )
        assert accumulation.total == 20.0
        assert len(set(accumulation.receipt_keys)) == 2

    def test_an_unknown_independence_label_weighs_nothing(self):
        reviewer_kp, reviewer = identity("reviewer.example.org")
        accumulation = accumulate(
            [self._receipt(reviewer, independence="totally-independent")],
            step_artifacts=["uART"],
            period="P1",
            public_keys={reviewer.get_did(): reviewer_kp.public_key_jwk},
        )
        assert accumulation.total == 0.0
        assert oversight_mod.REASON_UNKNOWN_INDEPENDENCE in accumulation.skipped

    def test_receipts_are_debited_by_their_weighted_share(self):
        external_kp, external = identity("redteam.example.org")
        internal_kp, internal = identity("safety.example.com")
        _, operator = identity("operator.example.com")
        keys = {
            external.get_did(): external_kp.public_key_jwk,
            internal.get_did(): internal_kp.public_key_jwk,
        }
        receipts = [
            self._receipt(external, nonce="x", measure=10, independence="external"),
            self._receipt(internal, nonce="i", measure=10),
        ]
        ledger = NonceLedger()
        accumulation = accumulate(
            receipts, step_artifacts=["uART"], period="P1", public_keys=keys, ledger=ledger
        )
        assert accumulation.total == 25.0
        authorize_step(
            operator,
            step_id="s1",
            compute_measure=150,
            accumulation=accumulation,
            ratio=0.1,
            ledger=ledger,
        )
        internal_key = oversight_mod.receipt_key(internal.get_did(), "i")
        assert ledger.available(internal_key, 10) == 10.0

    def test_authorizing_without_the_accumulation_ledger_is_refused(self):
        reviewer_kp, reviewer = identity("reviewer.example.org")
        _, operator = identity("operator.example.com")
        accumulation = accumulate(
            [self._receipt(reviewer, measure=100)],
            step_artifacts=["uART"],
            period="P1",
            public_keys={reviewer.get_did(): reviewer_kp.public_key_jwk},
        )
        with pytest.raises(PacingError):
            authorize_step(
                operator, step_id="s1", compute_measure=10, accumulation=accumulation, ratio=0.1
            )
        with pytest.raises(PacingError):
            authorize_step(
                operator,
                step_id="s1",
                compute_measure=10,
                accumulation=accumulation,
                ratio=0.1,
                ledger=NonceLedger(),
            )


# ---------------------------------------------------------------------------
# Load authorization and pace
# ---------------------------------------------------------------------------


class TestOversightAuthorizationFigures:
    """Only a plain number, finite and zero or more, can show the ratio is met."""

    def _authorization(self, signer, **figures):
        from vouch.profiles.pacing._common import base_credential

        subject = {"id": "step-1", "computeMeasure": 10.0, "oversightMeasure": 5.0}
        subject["requiredRatio"] = 0.5
        subject.update(figures)
        return base_credential(signer, oversight_mod.AUTHORIZATION_TYPE, subject)

    @pytest.mark.parametrize(
        "figures",
        [
            {"requiredRatio": "nan"},
            {"requiredRatio": "-inf"},
            {"oversightMeasure": "inf"},
            {"oversightMeasure": "Infinity"},
            {"computeMeasure": "-inf"},
            {"computeMeasure": "NaN"},
            # Text that spells a number is refused too, in any digits.
            {"oversightMeasure": "5.0"},
            {"requiredRatio": "\u0660.\u0665"},
            {"computeMeasure": "\uff11\uff10"},
            {"oversightMeasure": True},
            {"requiredRatio": None},
            # A negative figure would let zero review pass.
            {"computeMeasure": -100.0, "oversightMeasure": 0.0},
            {"requiredRatio": -0.5, "oversightMeasure": 0.0},
            {"oversightMeasure": -1.0, "computeMeasure": 0.0},
        ],
    )
    def test_a_figure_that_is_not_a_plain_number_is_refused(self, figures):
        keypair, signer = identity("operator.example.org")
        authorization = self._authorization(signer, **figures)
        reasons = oversight_mod.verify_authorization(authorization, keypair.public_key_jwk)
        assert reasons == [oversight_mod.REASON_RATIO_NOT_MET]

    @pytest.mark.parametrize(
        "expected", [float("nan"), float("inf"), "nan", "-inf", "0.5", True, -0.5, 0.6]
    )
    def test_an_expected_ratio_that_is_not_a_plain_number_is_refused(self, expected):
        keypair, signer = identity("operator.example.org")
        authorization = self._authorization(signer)
        assert oversight_mod.verify_authorization(authorization, keypair.public_key_jwk) == []
        reasons = oversight_mod.verify_authorization(
            authorization, keypair.public_key_jwk, expected_ratio=expected
        )
        assert reasons == [oversight_mod.REASON_RATIO_NOT_MET]


class TestLoadAndPace:
    TENSORS = [("w", b"\x01" * 64)]

    def _quorum(self, envelope, decay, anchored_at):
        holders = [identity("h%d.example.org" % index) for index in range(3)]
        policy = QuorumPolicy(holders=tuple(s.get_did() for _, s in holders), minimum=2)
        keys = {s.get_did(): kp.public_key_jwk for kp, s in holders}
        record = load_authorization(
            weight_identifier=identifier_for(self.TENSORS),
            envelope=envelope,
            decay_lambda=decay,
            anchored_at=anchored_at,
        )
        endorsements = [endorse_authorization(s, record) for _, s in holders[:2]]
        return record, endorsements, policy, keys

    def test_a_class_above_the_envelope_is_refused(self):
        now = datetime.now(timezone.utc)
        record, endorsements, policy, keys = self._quorum(
            {"maxConsequenceClass": pace_mod.CLASS_ROUTINE}, 0.0, now
        )
        decision = check_load(
            record=record,
            endorsements=endorsements,
            policy=policy,
            holder_public_keys=keys,
            tensors=self.TENSORS,
            deployment_class=pace_mod.CLASS_IRREVERSIBLE,
            at_time=now,
        )
        assert decision.admitted is False
        assert load_mod.REASON_CLASS_NOT_IN_ENVELOPE in decision.reasons
        routine = check_load(
            record=record,
            endorsements=endorsements,
            policy=policy,
            holder_public_keys=keys,
            tensors=self.TENSORS,
            deployment_class=pace_mod.CLASS_ROUTINE,
            at_time=now,
        )
        assert routine.admitted is True

    def test_an_envelope_without_a_maximum_class_admits_nothing(self):
        now = datetime.now(timezone.utc)
        record, endorsements, policy, keys = self._quorum({"maxRequests": 10}, 0.0, now)
        decision = check_load(
            record=record,
            endorsements=endorsements,
            policy=policy,
            holder_public_keys=keys,
            tensors=self.TENSORS,
            deployment_class=pace_mod.CLASS_ROUTINE,
            at_time=now,
        )
        assert load_mod.REASON_CLASS_NOT_IN_ENVELOPE in decision.reasons

    def test_a_slow_epoch_rate_cannot_replace_the_record_decay(self):
        now = datetime.now(timezone.utc)
        record, endorsements, policy, keys = self._quorum(
            {"maxConsequenceClass": pace_mod.CLASS_IRREVERSIBLE},
            1.0 / 600,
            now - timedelta(hours=2),
        )
        decision = check_load(
            record=record,
            endorsements=endorsements,
            policy=policy,
            holder_public_keys=keys,
            tensors=self.TENSORS,
            deployment_class=pace_mod.CLASS_IRREVERSIBLE,
            at_time=now,
            pace_lambda=0.0,
        )
        assert decision.admitted is False
        assert decision.standing < 0.01
        bad = check_load(
            record=record,
            endorsements=endorsements,
            policy=policy,
            holder_public_keys=keys,
            tensors=self.TENSORS,
            deployment_class=pace_mod.CLASS_ROUTINE,
            at_time=now,
            pace_lambda=float("nan"),
        )
        assert load_mod.REASON_BAD_PACE_RATE in bad.reasons

    def test_the_epoch_already_seen_stays_in_force(self):
        now = datetime.now(timezone.utc)
        fast = pace_epoch(epoch=6, pace_lambda=1.0 / 600, effective_from=now - timedelta(hours=2))
        chosen = select_epoch([fast], at_time=now, floor_epoch=6)
        assert chosen is not None and chosen["epoch"] == 6
        kept = select_epoch([], at_time=now, last_accepted=fast)
        assert kept is fast
        slow = pace_epoch(epoch=5, pace_lambda=0.0, effective_from=now - timedelta(hours=3))
        assert select_epoch([slow], at_time=now, last_accepted=fast) is fast

    def test_no_epoch_in_force_does_not_read_as_no_decay(self):
        with pytest.raises(PacingError):
            effective_lambda(None)
        assert effective_lambda(None, default_lambda=0.01) == 0.01
        assert effective_lambda(None, stale_lambda=0.05) == 0.05


# ---------------------------------------------------------------------------
# Sequential delay: verifier cost and malformed input
# ---------------------------------------------------------------------------


class TestFuseVerifierCost:
    PARAMS = {"baseSteps": 200, "stepsPerUnit": 400.0, "exponent": 1.5, "maxSteps": 50000}

    def _advancement(self, operator, steps, interval, params=None):
        return base_credential(
            operator,
            fuse_mod.ADVANCEMENT_TYPE,
            {
                "id": "s",
                "operator": operator.get_did(),
                "referencePoint": 0.0,
                "measurement": 0.0,
                "increment": 0.0,
                "delayParameters": dict(params or fuse_mod.DEFAULT_PARAMETERS),
                "requiredSteps": steps,
                "logRoot": "uR",
                "registrationDigest": "uD",
                "delayProof": {
                    "function": fuse_mod.CheckpointedHashChain.name,
                    "steps": steps,
                    "checkpointInterval": interval,
                    "checkpoints": [],
                    "output": "uAAAA",
                },
            },
        )

    def test_a_huge_checkpoint_interval_is_refused_before_hashing(self):
        keypair, operator = identity("operator.example.com")
        credential = self._advancement(operator, 2_000_000, 10**12)
        started = time.time()
        reasons = check_advancement(
            credential, keypair.public_key_jwk, log_root="uR", registration_digest="uD"
        )
        assert reasons == [fuse_mod.REASON_PROOF_TOO_COSTLY]
        assert time.time() - started < 0.2

    def test_steps_above_the_committed_maximum_are_refused(self):
        keypair, operator = identity("operator.example.com")
        credential = self._advancement(operator, 10**9, 100, params=self.PARAMS)
        assert check_advancement(
            credential,
            keypair.public_key_jwk,
            log_root="uR",
            registration_digest="uD",
            parameters=self.PARAMS,
        ) == [fuse_mod.REASON_PROOF_TOO_COSTLY]

    def test_malformed_parameters_and_proofs_are_refusals(self):
        keypair, operator = identity("operator.example.com")
        credential = self._advancement(operator, 1000, 100)
        subject = dict(credential["credentialSubject"], delayParameters={"baseSteps": "x"})
        bad_params = base_credential(operator, fuse_mod.ADVANCEMENT_TYPE, subject)
        assert fuse_mod.REASON_PARAMS_MISMATCH in check_advancement(
            bad_params, keypair.public_key_jwk, log_root="uR", registration_digest="uD"
        )
        proof = dict(credential["credentialSubject"]["delayProof"], steps="many")
        subject = dict(credential["credentialSubject"], delayProof=proof)
        bad_proof = base_credential(operator, fuse_mod.ADVANCEMENT_TYPE, subject)
        assert fuse_mod.REASON_DELAY_PROOF_INVALID in check_advancement(
            bad_proof, keypair.public_key_jwk, log_root="uR", registration_digest="uD"
        )
        subject = dict(credential["credentialSubject"], increment="0.0")
        bad_increment = base_credential(operator, fuse_mod.ADVANCEMENT_TYPE, subject)
        assert fuse_mod.REASON_INCREMENT_MISMATCH in check_advancement(
            bad_increment, keypair.public_key_jwk, log_root="uR", registration_digest="uD"
        )


# ---------------------------------------------------------------------------
# Compute custody: provider sub-envelopes and a bound mandate
# ---------------------------------------------------------------------------


class TestCustodyEnvelopes:
    def _setup(self):
        operator_kp, operator = identity("operator.example.com")
        p1_kp, p1 = identity("p1.example.net")
        p2_kp, p2 = identity("p2.example.net")
        mandate = compute_mandate(
            operator,
            operator_did=operator.get_did(),
            period="P1",
            envelope=100,
            provider_envelopes={p1.get_did(): 50, p2.get_did(): 50},
        )
        return operator_kp, operator, (p1_kp, p1), (p2_kp, p2), mandate

    def test_each_provider_admits_only_its_own_share(self):
        operator_kp, _, (_, p1), (_, p2), mandate = self._setup()
        total = 0
        for provider in (p1, p2):
            controller = AdmissionController(
                mandate=mandate,
                mandate_public_key=operator_kp.public_key_jwk,
                provider_did=provider.get_did(),
            )
            receipt, why = controller.admit(
                provider, workload_id="w-big", period="P1", magnitude=100
            )
            assert receipt is None
            assert why == custody_mod.REASON_PROVIDER_ENVELOPE_EXCEEDED
            receipt, why = controller.admit(provider, workload_id="w", period="P1", magnitude=50)
            assert why is None
            total += 50
        assert total == 100

    def test_a_provider_the_mandate_does_not_name_admits_nothing(self):
        operator_kp, _, _, _, mandate = self._setup()
        _, stranger = identity("p3.example.net")
        controller = AdmissionController(
            mandate=mandate,
            mandate_public_key=operator_kp.public_key_jwk,
            provider_did=stranger.get_did(),
        )
        assert (
            controller.admit(stranger, workload_id="w", period="P1", magnitude=1)[1]
            == custody_mod.REASON_PROVIDER_NOT_IN_MANDATE
        )
        assert (
            controller.admit(stranger, workload_id="w", period="P1", magnitude=-5)[1]
            == custody_mod.REASON_INVALID_MAGNITUDE
        )

    def test_sub_envelopes_cannot_exceed_the_envelope(self):
        _, operator = identity("operator.example.com")
        with pytest.raises(PacingError):
            compute_mandate(
                operator,
                operator_did=operator.get_did(),
                period="P1",
                envelope=100,
                provider_envelopes={"did:a": 80, "did:b": 80},
            )

    def _books(self):
        operator_kp, operator, (p1_kp, p1), (p2_kp, p2), mandate = self._setup()
        controller = AdmissionController(
            mandate=mandate,
            mandate_public_key=operator_kp.public_key_jwk,
            provider_did=p1.get_did(),
        )
        receipt, _ = controller.admit(p1, workload_id="w1", period="P1", magnitude=40)
        ledger = declared_ledger(
            operator, period="P1", entries=[{"workload": "w1", "magnitude": 40}], mandate=mandate
        )
        keys = {p1.get_did(): p1_kp.public_key_jwk}
        return operator_kp, operator, mandate, receipt, ledger, keys, p1

    def test_reconcile_verifies_and_binds_the_mandate(self):
        operator_kp, operator, mandate, receipt, ledger, keys, p1 = self._books()
        clean = reconcile(
            ledger=ledger,
            receipts=[receipt],
            operator_public_key=operator_kp.public_key_jwk,
            provider_public_keys=keys,
            mandate=mandate,
            mandate_public_key=operator_kp.public_key_jwk,
        )
        assert clean == []
        unverified = reconcile(
            ledger=ledger,
            receipts=[receipt],
            operator_public_key=operator_kp.public_key_jwk,
            provider_public_keys=keys,
            mandate=mandate,
        )
        assert [d.kind for d in unverified] == [custody_mod.DIVERGENCE_INVALID_ENTRY]
        other_period = compute_mandate(
            operator, operator_did=operator.get_did(), period="P2", envelope=1000
        )
        wrong = reconcile(
            ledger=ledger,
            receipts=[receipt],
            operator_public_key=operator_kp.public_key_jwk,
            provider_public_keys=keys,
            mandate=other_period,
            mandate_public_key=operator_kp.public_key_jwk,
        )
        assert [d.kind for d in wrong] == [custody_mod.DIVERGENCE_INVALID_ENTRY]

    def test_a_receipt_under_another_mandate_is_an_invalid_entry(self):
        operator_kp, operator, mandate, _, ledger, keys, p1 = self._books()
        other = compute_mandate(
            operator,
            operator_did=operator.get_did(),
            period="P1",
            envelope=100,
            provider_envelopes={p1.get_did(): 100},
        )
        controller = AdmissionController(
            mandate=other,
            mandate_public_key=operator_kp.public_key_jwk,
            provider_did=p1.get_did(),
        )
        stray, _ = controller.admit(p1, workload_id="w1", period="P1", magnitude=40)
        divergences = reconcile(
            ledger=ledger,
            receipts=[stray],
            operator_public_key=operator_kp.public_key_jwk,
            provider_public_keys=keys,
            mandate=mandate,
            mandate_public_key=operator_kp.public_key_jwk,
        )
        assert custody_mod.DIVERGENCE_INVALID_ENTRY in [d.kind for d in divergences]


# ---------------------------------------------------------------------------
# Census: decommission period and prior root
# ---------------------------------------------------------------------------


class TestCensusChaining:
    def _census(self):
        operator_kp, operator = identity("operator.example.com")
        devices = [identity("dev%d.example.com" % index)[1] for index in range(2)]
        enrollments = [
            enroll_device(
                operator,
                device_did=device.get_did(),
                device_id="s%d" % index,
                hardware_attestation={"q": index},
            )
            for index, device in enumerate(devices)
        ]
        keys = {operator.get_did(): operator_kp.public_key_jwk}
        census, _ = build_census(operator.get_did(), enrollments, keys)
        return operator, devices, enrollments, keys, census

    def test_an_old_decommission_cannot_remove_a_device_later(self):
        operator, devices, enrollments, keys, census = self._census()
        old = decommission_device(
            operator, device_did=devices[0].get_did(), period="2024-Q1", reason="maintenance"
        )
        chained, reasons = chain_census(
            census,
            period="2026-Q4",
            enrollments=[],
            decommissions=[old],
            prior_enrollments=enrollments,
            public_keys=keys,
        )
        assert chained is None
        assert census_mod.REASON_WRONG_PERIOD in reasons

    def test_a_decommission_naming_another_operator_is_refused(self):
        operator, devices, enrollments, keys, census = self._census()
        forged = base_credential(
            operator,
            census_mod.DECOMMISSION_TYPE,
            {
                "id": devices[0].get_did(),
                "operator": "did:example:someone-else",
                "period": "2026-Q4",
                "reason": "x",
            },
        )
        _, reasons = chain_census(
            census,
            period="2026-Q4",
            enrollments=[],
            decommissions=[forged],
            prior_enrollments=enrollments,
            public_keys=keys,
        )
        assert census_mod.REASON_OPERATOR_MISMATCH in reasons

    def test_the_prior_root_is_recomputed_from_its_enrollments(self):
        operator, devices, enrollments, keys, census = self._census()
        reissued = enroll_device(
            operator,
            device_did=devices[0].get_did(),
            device_id="s0",
            hardware_attestation={"q": "swapped"},
        )
        _, reasons = chain_census(
            census,
            period="2026-Q4",
            enrollments=[],
            decommissions=[],
            prior_enrollments=[reissued, enrollments[1]],
            public_keys=keys,
        )
        assert census_mod.REASON_CENSUS_MISMATCH in reasons

    def test_a_decommission_bound_to_another_census_is_refused(self):
        operator, devices, enrollments, keys, census = self._census()
        bound = decommission_device(
            operator,
            device_did=devices[0].get_did(),
            period="2026-Q4",
            reason="retired",
            census_commitment="uOTHER",
        )
        _, reasons = chain_census(
            census,
            period="2026-Q4",
            enrollments=[],
            decommissions=[bound],
            prior_enrollments=enrollments,
            public_keys=keys,
        )
        assert census_mod.REASON_CENSUS_MISMATCH in reasons


# ---------------------------------------------------------------------------
# Sealed dissent: committed liveness gap and deduplicated corroboration
# ---------------------------------------------------------------------------


class TestDissentRelease:
    def test_a_liveness_condition_needs_a_committed_gap(self):
        with pytest.raises(PacingError):
            concern_object(
                subject_descriptor="lab-x",
                statement="s",
                release_conditions=[dissent_mod.RELEASE_LIVENESS_LAPSE],
            )

    def test_a_concern_without_a_gap_is_not_released_by_a_lapse(self):
        now = datetime.now(timezone.utc)
        concern = {
            "subjectDescriptor": "lab-x",
            "statement": "s",
            "releaseConditions": [dissent_mod.RELEASE_LIVENESS_LAPSE],
        }
        chain = dissent_mod.LivenessChain()
        chain.pulse(b"s" * 32, b"t" * 32, at_time=now)
        assert evaluate_release(concern, liveness=chain, at_time=now + timedelta(seconds=1)) == (
            False,
            [],
        )

    def test_the_committed_gap_cannot_be_shortened(self):
        now = datetime.now(timezone.utc)
        concern = concern_object(
            subject_descriptor="lab-x",
            statement="s",
            release_conditions=[dissent_mod.RELEASE_LIVENESS_LAPSE],
            max_gap_seconds=86400,
        )
        chain = dissent_mod.LivenessChain()
        chain.pulse(b"s" * 32, b"t" * 32, at_time=now)
        released, _ = evaluate_release(
            concern, liveness=chain, max_gap_seconds=1, at_time=now + timedelta(seconds=5)
        )
        assert released is False
        released, met = evaluate_release(concern, liveness=chain, at_time=now + timedelta(days=2))
        assert released is True
        assert met == [dissent_mod.RELEASE_LIVENESS_LAPSE]

    def _corroborated(self):
        _, public = escrow_keypair()
        salt = secrets.token_bytes(32)
        concern = concern_object(
            subject_descriptor="scaling-decision",
            statement="worry",
            release_conditions=[dissent_mod.RELEASE_CORROBORATION],
            corroboration_threshold=3,
        )
        registration = register_concern(concern, escrow_public_key=public, registry_salt=salt)
        return public, salt, concern, registration

    def test_a_repeated_entry_counts_once(self):
        public, salt, concern, registration = self._corroborated()
        entry = registration.log_entry()
        again = register_concern(
            concern,
            escrow_public_key=public,
            registry_salt=salt,
            blinding=registration.blinding,
        ).log_entry()
        assert again["commitment"] == entry["commitment"]
        released, _ = evaluate_release(
            concern,
            tag=registration.subject_tag,
            registry_entries=[entry, entry, again],
        )
        assert released is False

    def test_authors_known_to_the_registry_count_once_each(self):
        public, salt, concern, registration = self._corroborated()
        entries = [registration.log_entry()]
        for index in range(2):
            entries.append(
                register_concern(
                    concern_object(subject_descriptor="scaling-decision", statement="w%d" % index),
                    escrow_public_key=public,
                    registry_salt=salt,
                ).log_entry()
            )
        authors = {entry["commitment"]: "author-a" for entry in entries}
        assert dissent_mod.corroboration_count(entries, registration.subject_tag) == 3
        assert (
            dissent_mod.corroboration_count(entries, registration.subject_tag, authors=authors) == 1
        )
        released, _ = evaluate_release(
            concern,
            tag=registration.subject_tag,
            registry_entries=entries,
            registry_authors=authors,
        )
        assert released is False

    def test_a_zero_threshold_never_releases(self):
        public, salt, concern, registration = self._corroborated()
        forged = dict(concern, corroborationThreshold=0)
        released, _ = evaluate_release(
            forged, tag=registration.subject_tag, registry_entries=[registration.log_entry()]
        )
        assert released is False
        with pytest.raises(PacingError):
            concern_object(
                subject_descriptor="s",
                statement="t",
                release_conditions=[dissent_mod.RELEASE_CORROBORATION],
                corroboration_threshold=1,
            )


@pytest.mark.parametrize("text", ["uAQ==", "uAQ=", "uAAE", "uAAA", "uAR", "u", "AQ"])
def test_a_sealed_number_reads_only_in_its_shortest_form(text):
    """One number has one text, as in the Rust core, so Python and the core agree."""
    from vouch.profiles.pacing import _pedersen
    from vouch.profiles.pacing._common import PacingError

    with pytest.raises(PacingError):
        _pedersen.decode(text)
    assert _pedersen.decode("uAQ") == 1
    assert _pedersen.decode("uAA") == 0
