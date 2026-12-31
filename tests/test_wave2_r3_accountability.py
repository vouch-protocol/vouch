"""Adversarial tests: log evidence, red line history, restraint sampling, payees, audit trail.

Each test drives an input that the earlier code accepted or mishandled and
checks that it is now refused or placed correctly, along with the honest path
that must keep working.
"""

import json
import os
import secrets
import shutil
import sys
from decimal import Decimal

import pytest

from vouch import Signer, generate_identity
from vouch.accountability import audit_trail as at
from vouch.profiles import budgets as bud
from vouch.accountability import transparency
from vouch.profiles.pacing import (
    PeriodAccounting,
    RestraintPolicy,
    Threshold,
    TrustedLog,
    attest_restraint,
    build_census,
    build_openings,
    check_ordering,
    collect_round,
    commit_measurement,
    commit_policy,
    decide_admission,
    enroll_device,
    evidence_key,
    issue_execution,
    log_evidence,
    measurement_record,
    open_round,
    publish_policy,
    register_step,
    reveal_measurement,
    sample_workloads,
    verify_amendment_chain,
    verify_restraint,
    work_record,
    workload_commitment,
)
from vouch.profiles.pacing import _common as common_mod
from vouch.profiles.pacing import disclosure as disclosure_mod
from vouch.profiles.pacing import ordering as ordering_mod
from vouch.profiles.pacing import redline as redline_mod
from vouch.profiles.pacing import restraint as restraint_mod
from vouch.profiles.pacing._common import base_credential
from vouch.accountability.transparency import TransparencyLog, sign_tree_head

PERIOD = "2026-Q3"


def identity(domain):
    keypair = generate_identity(domain=domain)
    return keypair, Signer(private_key=keypair.private_key_jwk, did=keypair.did)


class Ledger:
    """A log, the records it holds in order, and the key that signs its heads."""

    def __init__(self):
        self.keypair, self.signer = identity("log.example.org")
        self.log_id = self.signer.get_did()
        self.log = TransparencyLog()
        self.entries = []

    def append(self, record):
        self.entries.append(record)
        return self.log.append(record)

    def filler(self, upto):
        while self.log.size < upto:
            self.append(secrets.token_hex(8))

    def head(self):
        return sign_tree_head(self.signer, self.log, log_id=self.log_id)

    def trusted(self, head=None):
        return TrustedLog(self.keypair.public_key_jwk, log_id=self.log_id, head=head)

    def every_index(self, head):
        """Evidence for every index each object record sits at, built by hand."""
        found = {}
        for index, record in enumerate(self.entries):
            if isinstance(record, dict):
                found.setdefault(evidence_key(record), []).append(
                    log_evidence(self.log, index, head)
                )
        return found

    def last_index(self, head):
        """A map where a later copy of a record overwrites the earlier one."""
        return {
            evidence_key(record): log_evidence(self.log, index, head)
            for index, record in enumerate(self.entries)
            if isinstance(record, dict)
        }


# ---------------------------------------------------------------------------
# F1: a record that sits at several indexes counts at its first one
# ---------------------------------------------------------------------------


def _round(round_id="r-1"):
    convenor_kp, convenor = identity("convenor.example.org")
    a_kp, a = identity("lab-a.example.com")
    b_kp, b = identity("lab-b.example.com")
    descriptor = open_round(
        convenor,
        round_id=round_id,
        participants=[a.get_did(), b.get_did()],
        schema={"m": "x"},
        closing_index=5,
        reveal_index=20,
        predicate=disclosure_mod.PREDICATE_MAXIMUM,
    )
    keys = {a.get_did(): a_kp.public_key_jwk, b.get_did(): b_kp.public_key_jwk}
    return convenor_kp, descriptor, a, b, keys


def _relogged_round():
    convenor_kp, descriptor, a, b, keys = _round()
    ledger = Ledger()
    ca = commit_measurement(a, descriptor=descriptor, value=50.0, blinding=b"A" * 16)
    ledger.append(ca)
    cb = commit_measurement(b, descriptor=descriptor, value=1.0, blinding=b"B" * 16)
    ledger.append(cb)
    ledger.filler(6)
    ra = reveal_measurement(a, descriptor=descriptor, value=50.0, blinding=b"A" * 16)
    ledger.append(ra)
    rb = reveal_measurement(b, descriptor=descriptor, value=1.0, blinding=b"B" * 16)
    ledger.append(rb)
    ledger.append(ca)  # A's commitment again, after the round closed
    ledger.filler(21)
    ledger.append(ra)  # A's reveal again, after the deadline
    return convenor_kp, descriptor, a, b, keys, ledger, (ca, cb, ra, rb)


def test_a_disclosure_record_appended_again_counts_at_its_first_index():
    convenor_kp, descriptor, a, b, keys, ledger, (ca, cb, ra, rb) = _relogged_round()
    head = ledger.head()
    state = collect_round(
        descriptor,
        commitments=[ca, cb],
        reveals=[ra, rb],
        participant_public_keys=keys,
        convenor_public_key=convenor_kp.public_key_jwk,
        log=ledger.trusted(head),
        evidence=ledger.every_index(head),
    )
    assert state.reasons == []
    assert state.states[a.get_did()] == disclosure_mod.STATE_REVEALED
    assert disclosure_mod.evaluate_predicate(descriptor, state)["result"] == a.get_did()


def test_scan_evidence_keeps_the_first_index_of_each_record():
    convenor_kp, descriptor, a, b, keys, ledger, (ca, cb, ra, rb) = _relogged_round()
    head = ledger.head()
    first = ordering_mod.scan_evidence(ledger.log, ledger.entries, head)
    assert first[evidence_key(ca)]["index"] == 0
    assert first[evidence_key(ra)]["index"] == 6
    every = ordering_mod.scan_evidence(ledger.log, ledger.entries, head, every_index=True)
    assert [item["index"] for item in every[evidence_key(ca)]] == [0, 8]
    assert [item["index"] for item in every[evidence_key(ra)]] == [6, 21]
    state = collect_round(
        descriptor,
        commitments=[ca, cb],
        reveals=[ra, rb],
        participant_public_keys=keys,
        convenor_public_key=convenor_kp.public_key_jwk,
        log=ledger.trusted(head),
        evidence=first,
    )
    assert state.reasons == []
    positions = ordering_mod.proven_positions(ca, every[evidence_key(ca)], ledger.trusted(head))
    assert [position.index for position in positions] == [0, 8]


def _policies():
    okp, op = identity("operator.example.com")
    ekp, ev = identity("evaluator.example.org")
    lax = publish_policy(
        op, commit_policy([Threshold("cyber", "cyber-uplift", ">=", 0.90, "halt")])
    )
    strict = publish_policy(
        op, commit_policy([Threshold("cyber", "cyber-uplift", ">=", 0.40, "halt")])
    )
    m = measurement_record(
        ev, measurement="cyber-uplift", value=0.52, subject_of_measurement="model-x"
    )
    return okp, op, ekp, lax, strict, m


def test_a_newer_policy_appended_again_after_the_measurement_still_counts_before_it():
    okp, op, ekp, lax, strict, m = _policies()
    ledger = Ledger()
    for record in (lax, strict, m, strict):
        ledger.append(record)
    head = ledger.head()
    common = dict(log=ledger.trusted(head), log_entries=ledger.entries)
    result = check_ordering(lax, m, okp.public_key_jwk, ekp.public_key_jwk, **common)
    assert result == [redline_mod.REASON_SUPERSEDED]
    assert check_ordering(strict, m, okp.public_key_jwk, ekp.public_key_jwk, **common) == []


# ---------------------------------------------------------------------------
# F2: every policy signed with the operator key counts, whatever its issuer
# ---------------------------------------------------------------------------


def test_a_policy_signed_with_the_operator_key_under_another_did_counts():
    okp, op, ekp, lax, _, m = _policies()
    alias = Signer(private_key=okp.private_key_jwk, did="did:web:operator-alt.example.com")
    strict = publish_policy(
        alias, commit_policy([Threshold("cyber", "cyber-uplift", ">=", 0.40, "halt")])
    )
    ledger = Ledger()
    for record in (lax, strict, m):
        ledger.append(record)
    head = ledger.head()
    common = dict(log=ledger.trusted(head), log_entries=ledger.entries)
    shown_lax = check_ordering(lax, m, okp.public_key_jwk, ekp.public_key_jwk, **common)
    assert shown_lax == [redline_mod.REASON_SUPERSEDED]
    # The verifier names the operator: a policy issued under another DID is not shown as its own.
    shown_alias = check_ordering(
        strict, m, okp.public_key_jwk, ekp.public_key_jwk, operator_did=op.get_did(), **common
    )
    assert shown_alias == [redline_mod.REASON_OPERATOR_MISMATCH]
    honest = check_ordering(
        strict, m, okp.public_key_jwk, ekp.public_key_jwk, operator_did=alias.get_did(), **common
    )
    assert honest == []


# ---------------------------------------------------------------------------
# F6: every entry between the policy and the measurement is read from the scan
# ---------------------------------------------------------------------------


def test_every_entry_between_policy_and_measurement_comes_from_the_scan():
    okp, op, ekp, lax, strict, m = _policies()
    ledger = Ledger()
    ledger.append(lax)
    ledger.append("filler-a")
    ledger.append(strict)
    ledger.append("filler-b")
    ledger.append(m)
    head = ledger.head()
    key = okp.public_key_jwk
    trusted = ledger.trusted(head)
    assert check_ordering(
        lax, m, key, ekp.public_key_jwk, log=trusted, log_entries=ledger.entries
    ) == [redline_mod.REASON_SUPERSEDED]
    # A scan with the newer policy left out does not hash to the head.
    gap = [lax, "filler-a", "filler-b", m]
    assert check_ordering(lax, m, key, ekp.public_key_jwk, log=trusted, log_entries=gap) == [
        ordering_mod.REASON_LOG_SCAN_MISMATCH
    ]
    for not_a_scan in (7, "entries", {"a": 1}):
        assert check_ordering(
            lax, m, key, ekp.public_key_jwk, log=trusted, log_entries=not_a_scan
        ) == [ordering_mod.REASON_LOG_SCAN_MISMATCH]
    # A newer policy read back as its canonical JSON string is still a policy.
    as_text = [
        json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        if isinstance(entry, dict)
        else entry
        for entry in ledger.entries
    ]
    assert ordering_mod.as_record(as_text[2]) == strict
    assert check_ordering(lax, m, key, ekp.public_key_jwk, log=trusted, log_entries=as_text) == [
        redline_mod.REASON_SUPERSEDED
    ]


def test_asserted_ordering_still_needs_a_history_list():
    okp, op = identity("operator.example.com")
    ekp, ev = identity("evaluator.example.org")
    policy = publish_policy(
        op, commit_policy([Threshold("cyber", "cyber-uplift", ">=", 0.9, "halt")]), log_index=1
    )
    m = measurement_record(
        ev, measurement="cyber-uplift", value=0.5, subject_of_measurement="x", log_index=5
    )
    asserted = dict(allow_asserted_ordering=True)
    for not_a_history in (7, None, "entries", {"a": 1}, (policy,), []):
        assert check_ordering(
            policy,
            m,
            okp.public_key_jwk,
            ekp.public_key_jwk,
            policy_history=not_a_history,
            **asserted,
        ) == ["policy_history_not_supplied"]
    newer = publish_policy(
        op, commit_policy([Threshold("cyber", "cyber-uplift", ">=", 0.4, "halt")]), log_index=3
    )
    result = check_ordering(
        policy,
        m,
        okp.public_key_jwk,
        ekp.public_key_jwk,
        policy_history=[policy, newer],
        **asserted,
    )
    assert result == [redline_mod.REASON_SUPERSEDED]
    assert result.ordering == ordering_mod.ORDERING_ASSERTED


def test_an_honest_history_with_other_records_in_between_passes():
    okp, op, ekp, lax, _, m = _policies()
    ledger = Ledger()
    ledger.append(lax)
    ledger.filler(5)
    ledger.append(m)
    head = ledger.head()
    result = check_ordering(
        lax,
        m,
        okp.public_key_jwk,
        ekp.public_key_jwk,
        log=ledger.trusted(head),
        log_entries=ledger.entries,
    )
    assert result == [] and result.ordering == ordering_mod.ORDERING_PROVEN


# ---------------------------------------------------------------------------
# F7: proven checks need the verifier's own head; heads name their log
# ---------------------------------------------------------------------------


def test_proven_checks_need_the_verifiers_own_head():
    okp, op, ekp, lax, _, m = _policies()
    honest = Ledger()
    honest.filler(3)
    honest.append(m)
    fork = TransparencyLog()
    fork.append(secrets.token_hex(8))
    fork.append(secrets.token_hex(8))
    fork.append(lax)
    fork_head = sign_tree_head(honest.signer, fork, log_id=honest.log_id)
    no_head = honest.trusted()
    result = check_ordering(
        lax,
        m,
        okp.public_key_jwk,
        ekp.public_key_jwk,
        log=no_head,
        log_entries=honest.entries,
    )
    assert result == ["trusted_head_missing"]
    assert no_head.head_failure() == "trusted_head_missing"
    assert no_head.consistent_with_head(fork_head, None) is False
    assert ordering_mod.prove_position(lax, log_evidence(fork, 2, fork_head), no_head) is None
    assert verify_amendment_chain([lax], okp.public_key_jwk, log=no_head) == [
        ordering_mod.REASON_TRUSTED_HEAD_MISSING
    ]
    convenor_kp, descriptor, a, b, keys = _round()
    state = collect_round(
        descriptor,
        commitments=[],
        reveals=[],
        participant_public_keys=keys,
        convenor_public_key=convenor_kp.public_key_jwk,
        log=no_head,
        evidence={},
    )
    assert state.reasons == [ordering_mod.REASON_TRUSTED_HEAD_MISSING]
    registration = register_step(
        op,
        step_id="run-1",
        configuration={"scale": "tier-3"},
        evaluation_plan={"evaluations": ["cyber"]},
        min_seconds=60,
        objection_authorities=["did:web:institute.example.org"],
    )
    ledger = Ledger()
    index = ledger.append(registration)
    head = ledger.head()
    decision = decide_admission(
        issue_execution(op, registration=registration),
        registration,
        {"scale": "tier-3"},
        okp.public_key_jwk,
        log=ledger.trusted(),
        registration_evidence=log_evidence(ledger.log, index, head),
    )
    assert decision.reason == ordering_mod.REASON_TRUSTED_HEAD_MISSING


def test_sign_tree_head_needs_the_log_id():
    ledger = Ledger()
    ledger.append({"a": 1})
    with pytest.raises(TypeError):
        sign_tree_head(ledger.signer, ledger.log)
    with pytest.raises(transparency.TransparencyError):
        sign_tree_head(ledger.signer, ledger.log, log_id="")
    head = sign_tree_head(ledger.signer, ledger.log, log_id="https://log.example.org/main")
    assert head["credentialSubject"]["logId"] == "https://log.example.org/main"


# ---------------------------------------------------------------------------
# F3, F4: the sample is drawn from a seed bound to the period and a later head
# ---------------------------------------------------------------------------


def _fleet(magnitudes, salts=None, period=PERIOD):
    operator_kp, operator = identity("operator.example.com")
    devices = [identity("d%d.example.com" % i) for i in range(len(magnitudes))]
    enrollments = [
        enroll_device(
            operator, device_did=s.get_did(), device_id="s%d" % i, hardware_attestation={"q": i}
        )
        for i, (_, s) in enumerate(devices)
    ]
    census, reasons = build_census(
        operator.get_did(), enrollments, {operator.get_did(): operator_kp.public_key_jwk}
    )
    assert reasons == []
    accounting = PeriodAccounting(census=census, period=period)
    per_record = {}
    salts = salts or [b"s" * 16] * len(magnitudes)
    handles = [workload_commitment("run-%d" % i, salts[i]) for i in range(len(magnitudes))]
    for i, ((kp, s), m) in enumerate(zip(devices, magnitudes)):
        record, blinding = work_record(
            s,
            census_commitment=census.commitment_digest,
            period=period,
            workload=handles[i],
            magnitude=m,
        )
        assert accounting.add_record(record, kp.public_key_jwk)
        per_record[s.get_did()] = (m, blinding)
        DEVICE_KEYS[s.get_did()] = kp.public_key_jwk
    return operator_kp, operator, accounting, build_openings(accounting, per_record), handles


DEVICE_KEYS = {}


def _logged(accounting, verifier_seed, extra_after_head=()):
    """The verifier commits its seed, the records are logged, and the head closes the period."""
    ledger = Ledger()
    ledger.append(restraint_mod.seed_commitment(verifier_seed, period=accounting.period))
    records = list(accounting.records.values()) + list(accounting.absences.values())
    for record in records:
        ledger.append(record)
    ledger.append(restraint_mod.seed_reveal(verifier_seed, period=accounting.period))
    head = ledger.head()
    for record in extra_after_head:
        ledger.append(record)
    return ledger, head


def _scanned(ledger, head):
    return dict(
        log=ledger.trusted(head), log_entries=ledger.entries, device_public_keys=DEVICE_KEYS
    )


def test_a_fixed_verifier_seed_on_its_own_is_refused():
    magnitudes = [10, 10, 10, 10, 10, 9000]
    fixed = "verifier-seed-2026-fixed-in-the-policy-file"
    policy = RestraintPolicy(min_sample_size=3, sample_seed=fixed, max_ceiling=100)
    # The seed is known in advance, so the heavy workload's salt is chosen to miss it.
    others = [workload_commitment("run-%d" % i, b"s" * 16) for i in range(5)]
    salt = b""
    for n in range(1000):
        salt = ("grind-%d" % n).encode().ljust(16, b"-")
        heavy = workload_commitment("run-5", salt)
        if heavy not in sample_workloads(fixed, others + [heavy], 3):
            break
    operator_kp, operator, accounting, openings, _ = _fleet(
        magnitudes, salts=[b"s" * 16] * 5 + [salt]
    )
    attestation = attest_restraint(
        operator,
        accounting,
        ceiling=100,
        quota=100000,
        mode=restraint_mod.MODE_SAMPLED,
        seed_root=fixed,
        sample_size=3,
        openings=openings,
    )
    reasons = verify_restraint(attestation, operator_kp.public_key_jwk, accounting, policy=policy)
    assert restraint_mod.REASON_SEED_STATIC in reasons
    assert policy.sample_seed == fixed
    # A one-time seed committed before the records draws a sample the operator
    # could not aim at, and the ground attestation no longer matches it.
    verifier_seed = restraint_mod.new_sample_seed()
    ledger, head = _logged(accounting, verifier_seed)
    refused = verify_restraint(
        attestation,
        operator_kp.public_key_jwk,
        accounting,
        policy=RestraintPolicy(min_sample_size=3, min_sample_fraction=0.5),
        sample_seed=verifier_seed,
        **_scanned(ledger, head),
    )
    assert restraint_mod.REASON_SEED_MISMATCH in refused
    assert refused.seed_basis == restraint_mod.SEED_VERIFIER


def test_the_committed_seed_is_bound_to_its_period():
    operator_kp, operator, accounting, openings, _ = _fleet([10, 20, 30, 40])
    verifier_seed = restraint_mod.new_sample_seed()
    ledger, head = _logged(accounting, verifier_seed)
    seed = restraint_mod.sample_seed_for(
        verifier_seed, period=PERIOD, period_root=accounting.period_root()
    )
    half = RestraintPolicy(min_sample_fraction=0.5)
    attestation = attest_restraint(
        operator,
        accounting,
        ceiling=100,
        quota=1000,
        mode=restraint_mod.MODE_SAMPLED,
        seed_root=seed,
        sample_size=2,
        openings=openings,
    )
    bound = dict(sample_seed=verifier_seed, **_scanned(ledger, head))
    assert (
        verify_restraint(attestation, operator_kp.public_key_jwk, accounting, policy=half, **bound)
        == []
    )
    # The next period has its own root, so last period's derived seed does not carry over.
    operator2_kp, operator2, accounting2, openings2, _ = _fleet([10, 20, 30, 40], period="2026-Q4")
    next_seed = restraint_mod.new_sample_seed()
    ledger2, head2 = _logged(accounting2, next_seed)
    reused = attest_restraint(
        operator2,
        accounting2,
        ceiling=100,
        quota=1000,
        mode=restraint_mod.MODE_SAMPLED,
        seed_root=seed,
        sample_size=2,
        openings=openings2,
    )
    assert restraint_mod.REASON_SEED_MISMATCH in verify_restraint(
        reused,
        operator2_kp.public_key_jwk,
        accounting2,
        policy=half,
        sample_seed=next_seed,
        **_scanned(ledger2, head2),
    )
    # Without the verifier's scan the seed binds nothing.
    assert restraint_mod.REASON_SEED_NOT_BOUND in verify_restraint(
        attestation,
        operator_kp.public_key_jwk,
        accounting,
        policy=half,
        sample_seed=verifier_seed,
    )
    # A log without its head cannot be scanned.
    assert ordering_mod.REASON_TRUSTED_HEAD_MISSING in verify_restraint(
        attestation,
        operator_kp.public_key_jwk,
        accounting,
        policy=half,
        sample_seed=verifier_seed,
        log=ledger.trusted(),
        log_entries=ledger.entries,
        device_public_keys=DEVICE_KEYS,
    )


def test_the_sample_must_reach_the_policy_share_of_workloads():
    magnitudes = [10] * 20
    operator_kp, operator, accounting, openings, _ = _fleet(magnitudes)
    key = operator_kp.public_key_jwk

    def sampled(size):
        attestation = attest_restraint(
            operator,
            accounting,
            ceiling=100,
            quota=10000,
            mode=restraint_mod.MODE_SAMPLED,
            seed_root="uoperator",
            sample_size=size,
            openings=openings,
        )
        return attestation

    share = RestraintPolicy(min_sample_size=3, min_sample_fraction=0.5, allow_operator_seed=True)
    assert restraint_mod.REASON_SAMPLE_TOO_SMALL in verify_restraint(
        sampled(3), key, accounting, policy=share
    )
    assert verify_restraint(sampled(10), key, accounting, policy=share) == []
    # The default opens every workload.
    default_share = RestraintPolicy(allow_operator_seed=True)
    assert default_share.min_sample_fraction == 1.0
    assert restraint_mod.REASON_SAMPLE_TOO_SMALL in verify_restraint(
        sampled(10), key, accounting, policy=default_share
    )
    assert verify_restraint(sampled(20), key, accounting, policy=default_share) == []
    assert restraint_mod.required_sample_size(RestraintPolicy(min_sample_fraction=0.1), 30) == 3
    assert restraint_mod.required_sample_size(share, 600) == 300
    for bad in (0, -0.5, 1.5, float("nan"), float("inf"), True, "0.5"):
        with pytest.raises(common_mod.PacingError):
            RestraintPolicy(min_sample_fraction=bad)


# ---------------------------------------------------------------------------
# F5: a copied commitment is ignored; the holder that opens it keeps it
# ---------------------------------------------------------------------------


def _copy_of(b, descriptor, commitment, log_index=None):
    body = {
        "id": "r-1#" + b.get_did(),
        "round": "r-1",
        "descriptor": disclosure_mod.descriptor_digest(descriptor),
        "participant": b.get_did(),
        "commitment": commitment["credentialSubject"]["commitment"],
    }
    if log_index is not None:
        body["logIndex"] = log_index
    return base_credential(b, disclosure_mod.COMMITMENT_TYPE, body)


def test_a_copy_logged_first_does_not_displace_the_participant_that_opens_it():
    convenor_kp, descriptor, a, b, keys = _round()
    ca = commit_measurement(a, descriptor=descriptor, value=50.0, blinding=b"A" * 16)
    cb = _copy_of(b, descriptor, ca)
    ra = reveal_measurement(a, descriptor=descriptor, value=50.0, blinding=b"A" * 16)
    ledger = Ledger()
    ledger.append(cb)
    ledger.append(ca)
    ledger.filler(6)
    ledger.append(ra)
    head = ledger.head()
    state = collect_round(
        descriptor,
        commitments=[ca, cb],
        reveals=[ra],
        participant_public_keys=keys,
        convenor_public_key=convenor_kp.public_key_jwk,
        log=ledger.trusted(head),
        evidence=ledger.last_index(head),
    )
    assert state.states[a.get_did()] == disclosure_mod.STATE_REVEALED
    assert state.states[b.get_did()] == disclosure_mod.STATE_NOT_COMMITTED
    assert state.disqualified == []
    assert disclosure_mod.REASON_COPIED_COMMITMENT in state.reasons
    assert b.get_did() in state.non_committers


def test_a_copy_claiming_an_earlier_index_is_ignored_in_asserted_mode():
    convenor_kp, descriptor, a, b, keys = _round()
    ca = commit_measurement(a, descriptor=descriptor, value=50.0, blinding=b"A" * 16, log_index=2)
    cb = _copy_of(b, descriptor, ca, log_index=0)
    ra = reveal_measurement(a, descriptor=descriptor, value=50.0, blinding=b"A" * 16, log_index=7)
    state = collect_round(
        descriptor,
        commitments=[ca, cb],
        reveals=[ra],
        participant_public_keys=keys,
        convenor_public_key=convenor_kp.public_key_jwk,
        allow_asserted_ordering=True,
        log_size=30,
    )
    assert state.states[a.get_did()] == disclosure_mod.STATE_REVEALED
    assert state.states[b.get_did()] == disclosure_mod.STATE_NOT_COMMITTED
    assert disclosure_mod.evaluate_predicate(descriptor, state)["result"] == a.get_did()


def test_two_commitments_from_one_participant_still_disqualify_it():
    convenor_kp, descriptor, a, b, keys = _round()
    c1 = commit_measurement(a, descriptor=descriptor, value=10.0, blinding=b"1" * 16, log_index=1)
    c2 = commit_measurement(a, descriptor=descriptor, value=90.0, blinding=b"2" * 16, log_index=2)
    cb = commit_measurement(b, descriptor=descriptor, value=50.0, blinding=b"B" * 16, log_index=3)
    r2 = reveal_measurement(a, descriptor=descriptor, value=90.0, blinding=b"2" * 16, log_index=8)
    state = collect_round(
        descriptor,
        commitments=[c1, c2, cb, c1],
        reveals=[r2],
        participant_public_keys=keys,
        convenor_public_key=convenor_kp.public_key_jwk,
        allow_asserted_ordering=True,
        log_size=30,
    )
    assert state.states[a.get_did()] == disclosure_mod.STATE_DISQUALIFIED
    assert disclosure_mod.REASON_DUPLICATE_COMMITMENT in state.reasons
    assert state.states[b.get_did()] == disclosure_mod.STATE_UNREVEALED


# ---------------------------------------------------------------------------
# F8, F11: payee names and bounded reasons
# ---------------------------------------------------------------------------


@pytest.fixture
def capped():
    pkp, principal = identity("principal.example.com")
    _, agent = identity("agent-a.example.com")
    credential = bud.build_budget_credential(
        principal,
        subject_did=agent.get_did(),
        currency="USD",
        per_transaction=1000,
        per_counterparty={"acme.com": 50},
    )
    return credential, pkp.public_key_jwk, agent.get_did()


def _mandate(capped, payee, **extra):
    credential, key, agent = capped
    mandate = {"amount": 900, "currency": "USD", "payee": payee}
    mandate.update(extra)
    return bud.verify_mandate_within_budget(
        credential, mandate, budget_public_key=key, agent_did=agent
    )


@pytest.mark.parametrize(
    "payee",
    [
        "ac­me.com",
        "ac​me.com",
        "acme‍.com",
        "﻿acme.com",
        "acme⁠.com",
        "acme\U000e0041.com",
        "a️cme.com",
        "acme᠎.com",
        "acme\u0007.com",
    ],
)
def test_a_payee_with_an_invisible_character_is_refused(capped, payee):
    verdict = _mandate(capped, payee)
    assert not verdict.allowed and verdict.reasons == ["counterparty_invalid"]


@pytest.mark.parametrize(
    "payee", ["acme。com", "acme｡com", "acme．com", "acme.com.", "ACME.COM", " acme.com "]
)
def test_payee_spellings_of_one_name_meet_the_same_cap(capped, payee):
    verdict = _mandate(capped, payee)
    assert not verdict.allowed
    assert verdict.reasons == ["over_counterparty:acme.com:0+900>50"]


def test_the_running_tally_cannot_be_split_across_spellings(capped):
    credential, key, agent = capped
    verifier = bud.BudgetVerifier(credential, public_key=key, agent_did=agent)
    assert verifier.check_and_record(45, counterparty="acme.com", currency="USD").allowed
    for spelling in ("ac­me.com", "ac​me.com"):
        assert verifier.check_and_record(45, counterparty=spelling, currency="USD").reasons == [
            "counterparty_invalid"
        ]
    assert verifier.check_and_record(45, counterparty="acme。com", currency="USD").reasons == [
        "over_counterparty:acme.com:45+45>50"
    ]
    # A cap whose own name holds an invisible character is malformed.
    pkp, principal = identity("principal.example.com")
    bad = bud.build_budget_credential(
        principal, subject_did=agent, currency="USD", per_counterparty={"ac­me.com": 5}
    )
    refused = bud.BudgetVerifier(bad, public_key=pkp.public_key_jwk, agent_did=agent)
    assert (
        "budget_limit_malformed:perCounterparty"
        in refused.check_payment(1, counterparty="x", currency="USD").reasons
    )


def test_reasons_never_repeat_long_caller_input(capped):
    credential, key, agent = capped
    big = _mandate(capped, "x", currency="U" * 5_000_000)
    assert big.reasons == ["currency_mismatch"]
    nested = []
    for _ in range(5000):
        nested = [nested]
    deep = bud.verify_mandate_within_budget(
        credential,
        {"amount": 1, "currency": nested, "payee": "x"},
        budget_public_key=key,
        agent_did=agent,
    )
    assert not deep.allowed and deep.reasons == ["currency_mismatch"]
    verifier = bud.BudgetVerifier(credential, public_key=key, agent_did=agent)
    long_scope = verifier.check_payment(1, counterparty="x", currency="USD", scope="s" * 10_000)
    assert long_scope.reasons == ["scope_not_granted"]
    odd_scope = verifier.check_payment(1, counterparty="x", currency="USD", scope="a\nb")
    assert odd_scope.reasons == ["scope_not_granted"]
    short_scope = verifier.check_payment(1, counterparty="x", currency="USD", scope="travel")
    assert short_scope.reasons == ["scope_not_granted:travel"]
    huge = Decimal("1." + "1" * 200)
    assert verifier.check_payment(huge, counterparty="x", currency="USD").reasons == [
        "amount_invalid"
    ]
    assert all(len(reason) < 200 for reason in big.reasons + deep.reasons)


# ---------------------------------------------------------------------------
# F9, F10: the audit trail file
# ---------------------------------------------------------------------------


posix_only = pytest.mark.skipif(sys.platform.startswith("win"), reason="symbolic links need POSIX")


@posix_only
def test_an_audit_trail_path_that_is_a_symbolic_link_is_refused(tmp_path):
    target = tmp_path / "elsewhere" / "authorized_keys"
    target.parent.mkdir()
    link = tmp_path / "trail.jsonl"
    os.symlink(str(target), str(link))
    with pytest.raises(ValueError, match="symbolic link"):
        trail = at.AuditTrail(str(link))
        trail.append("login")
    assert not target.exists()


@posix_only
def test_a_link_or_another_trail_swapped_in_after_open_is_refused(tmp_path):
    path = tmp_path / "trail.jsonl"
    trail = at.AuditTrail(str(path))
    for i in range(3):
        trail.append("act-%d" % i)
    copy = tmp_path / "copy.jsonl"
    shutil.copy(str(path), str(copy))
    kept = tmp_path / "kept.jsonl"
    os.rename(str(path), str(kept))  # the original stays on disk, so its inode is not reused
    os.symlink(str(copy), str(path))
    with pytest.raises(ValueError, match="symbolic link"):
        trail.append("act-3")
    assert len(at.load_trail(str(copy))) == 3
    os.unlink(str(path))
    shutil.copy(str(copy), str(path))  # a copy that holds every entry
    trail.append("act-3")
    assert len(at.load_trail(str(path))) == 4
    os.unlink(str(path))
    other = at.AuditTrail(str(path))
    for i in range(5):
        other.append("other-%d" % i)
    with pytest.raises(ValueError, match="rewritten or forked"):
        trail.append("act-4")
    assert len(at.load_trail(str(path))) == 5


def test_an_audit_trail_path_that_is_not_a_regular_file_is_refused(tmp_path):
    folder = tmp_path / "folder"
    folder.mkdir()
    with pytest.raises(ValueError, match="regular file"):
        at.AuditTrail(str(folder))


def test_an_unchanged_file_is_not_read_again_on_append(tmp_path, monkeypatch):
    path = tmp_path / "trail.jsonl"
    seed = at.AuditTrail()
    for i in range(200):
        seed.append("bulk-%d" % i, metadata={"blob": "x" * 1024})
    with open(str(path), "w") as fh:
        for entry in seed.entries:
            fh.write(json.dumps(entry.to_dict()) + "\n")
    size = os.path.getsize(str(path))
    trail = at.AuditTrail(str(path))
    trail.append("first")
    read = []
    real_read = os.read

    def counting_read(fd, n):
        chunk = real_read(fd, n)
        read.append(len(chunk))
        return chunk

    monkeypatch.setattr(at.os, "read", counting_read)
    for i in range(5):
        trail.append("probe-%d" % i)
    monkeypatch.undo()
    assert sum(read) < size // 4
    reopened = at.AuditTrail(str(path))
    assert len(reopened) == 206 and reopened.verify() == (True, None)


def test_a_same_size_rewrite_right_after_an_append_is_still_caught(tmp_path):
    path = tmp_path / "trail.jsonl"
    trail = at.AuditTrail(str(path))
    for i in range(3):
        trail.append("act-%d" % i, timestamp="2026-06-14T00:00:0%dZ" % i)
    forged = at.AuditTrail()
    for i in range(3):
        forged.append("act-%d" % (7 if i == 1 else i), timestamp="2026-06-14T00:00:0%dZ" % i)
    size = os.path.getsize(str(path))
    with open(str(path), "r+") as fh:  # rewritten in place: same inode, same size
        fh.write("".join(json.dumps(e.to_dict()) + "\n" for e in forged.entries))
    assert os.path.getsize(str(path)) == size
    with pytest.raises(ValueError, match="rewritten|does not verify"):
        trail.append("act-3")


def test_a_torn_last_line_is_removed_only_on_request(tmp_path):
    path = tmp_path / "trail.jsonl"
    trail = at.AuditTrail(str(path))
    for i in range(3):
        trail.append("act-%d" % i)
    whole = os.path.getsize(str(path))
    with open(str(path), "ab") as fh:
        fh.write(b'{"seq": 3, "timest')
    with pytest.raises(ValueError):
        trail.append("act-3")
    with pytest.raises(ValueError):
        at.AuditTrail(str(path))
    assert os.path.getsize(str(path)) == whole + 18  # nothing removed by itself
    assert at.truncate_torn_tail(str(path)) == 18
    assert os.path.getsize(str(path)) == whole
    trail.append("act-3")
    reopened = at.AuditTrail(str(path))
    assert len(reopened) == 4 and reopened.verify() == (True, None)
    # A complete last line, with or without its newline, is never cut.
    assert at.truncate_torn_tail(str(path)) == 0
    with open(str(path), "rb") as fh:
        data = fh.read()
    with open(str(path), "wb") as fh:
        fh.write(data.rstrip(b"\n"))
    assert at.truncate_torn_tail(str(path)) == 0
    assert len(at.AuditTrail(str(path))) == 4


@posix_only
def test_torn_tail_recovery_refuses_a_symbolic_link(tmp_path):
    real = tmp_path / "real.jsonl"
    real.write_bytes(b'{"seq": 0, "times')
    link = tmp_path / "link.jsonl"
    os.symlink(str(real), str(link))
    with pytest.raises(ValueError, match="symbolic link"):
        at.truncate_torn_tail(str(link))
    assert real.read_bytes() == b'{"seq": 0, "times'
