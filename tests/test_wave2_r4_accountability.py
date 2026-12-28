"""Adversarial tests: record identity, restraint seeds, ordering scans, reputation, trails, payees.

Each test drives an input that the earlier code accepted or mishandled and
checks that it is now refused or counted correctly, along with the honest path
that must keep working.
"""

import copy
import json
import os
import secrets
from datetime import datetime, timedelta, timezone
from decimal import Decimal

import pytest

from vouch import Signer, generate_identity
from vouch.crypto import data_integrity
from vouch.accountability import audit_trail as at
from vouch.profiles import budgets as bud
from vouch.heartbeat.intent import TIER_CRITICAL, verify_intent_freshness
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
    object_to_step,
    open_round,
    publish_policy,
    register_step,
    reveal_measurement,
    sample_workloads,
    scan_evidence,
    verify_restraint,
    work_record,
    workload_commitment,
)
from vouch.profiles.pacing import _common as common_mod
from vouch.profiles.pacing import census as census_mod
from vouch.profiles.pacing import disclosure as disclosure_mod
from vouch.profiles.pacing import load_auth as load_auth_mod
from vouch.profiles.pacing import ordering as ordering_mod
from vouch.profiles.pacing import pace as pace_mod
from vouch.profiles.pacing import prereg as prereg_mod
from vouch.profiles.pacing import redline as redline_mod
from vouch.profiles.pacing import restraint as restraint_mod
from vouch.profiles.reasoning import (
    LocalEscrow,
    build_justification,
    evidence_anchor,
    justification_digest,
    sign_reasoned_action,
    verify_escrow_receipt,
)
from vouch.profiles.reputation.receipts import RELIABILITY, build_state_receipt
from vouch.profiles.reputation.aggregate import aggregate_receipts
from vouch.profiles.reputation.disputes import build_dispute, build_dispute_resolution
from vouch.profiles.reputation.disputes import _digest as dispute_digest
from vouch.profiles.reputation.ledger import ReputationLedger
from vouch.accountability.transparency import TransparencyLog, sign_tree_head

PERIOD = "2026-Q4"


def identity(domain):
    keypair = generate_identity(domain=domain)
    return keypair, Signer(private_key=keypair.private_key_jwk, did=keypair.did)


def second_form(credential):
    """The same signed credential in its other form: without the copy of the
    document's @context its proof carries, or with it when it has none."""
    other = copy.deepcopy(credential)
    if "@context" in other["proof"]:
        del other["proof"]["@context"]
    else:
        other["proof"]["@context"] = other["@context"]
    return other


def odd_context(credential):
    """The same signed credential with a proof @context that is not the document's."""
    other = copy.deepcopy(credential)
    other["proof"]["@context"] = ["https://other.example"]
    return other


class Ledger:
    """A log, the entries it holds in order, and the key that signs its heads."""

    def __init__(self):
        self.keypair, self.signer = identity("log.example.org")
        self.log_id = "https://log.example.org/pacing"
        self.log = TransparencyLog()
        self.entries = []

    def append(self, entry):
        self.entries.append(entry)
        return self.log.append(entry)

    def filler(self, count):
        for _ in range(count):
            self.append(secrets.token_hex(8))

    def head(self):
        return sign_tree_head(self.signer, self.log, log_id=self.log_id)

    def trusted(self, head=None):
        return TrustedLog(self.keypair.public_key_jwk, log_id=self.log_id, head=head)


# ---------------------------------------------------------------------------
# H1: one signed record, two forms
# ---------------------------------------------------------------------------


def test_the_content_digest_is_the_document_half_of_the_signing_input():
    keypair, signer = identity("issuer.example.com")
    record = common_mod.base_credential(signer, "VouchExampleRecord", {"id": "x"})
    other = second_form(record)
    # The second form still verifies at the Data Integrity layer, as the spec allows.
    public = data_integrity.verify_proof
    from vouch.verifier import _coerce_ed25519_public_key

    key = _coerce_ed25519_public_key(keypair.public_key_jwk)
    assert public(record, key) and public(other, key)
    assert data_integrity.content_digest(record) == data_integrity.content_digest(other)
    unsigned = {k: v for k, v in record["proof"].items() if k != "proofValue"}
    assert data_integrity.hash_data(record, unsigned)[32:] == data_integrity.content_digest(record)


def test_pacing_records_take_only_a_copy_of_their_context_in_the_proof():
    keypair, signer = identity("issuer.example.com")
    record = common_mod.base_credential(signer, "VouchExampleRecord", {"id": "x"})
    # The signer writes the copy; the form without it (signed before proofs
    # carried it) verifies too.
    assert record["proof"]["@context"] == record["@context"]
    assert common_mod.verify_credential(record, keypair.public_key_jwk, "VouchExampleRecord")
    assert common_mod.verify_credential(
        second_form(record), keypair.public_key_jwk, "VouchExampleRecord"
    )
    assert not common_mod.verify_credential(
        odd_context(record), keypair.public_key_jwk, "VouchExampleRecord"
    )
    prefix = copy.deepcopy(record)
    prefix["proof"]["@context"] = record["@context"][:1]
    assert not common_mod.verify_credential(prefix, keypair.public_key_jwk, "VouchExampleRecord")


def test_both_forms_of_a_record_share_one_key_and_the_first_index_counts():
    _, signer = identity("issuer.example.com")
    record = common_mod.base_credential(signer, "VouchExampleRecord", {"id": "x"})
    other = second_form(record)
    assert evidence_key(record) == evidence_key(other)
    ledger = Ledger()
    ledger.append(other)
    ledger.filler(2)
    ledger.append(record)
    head = ledger.head()
    evidence = scan_evidence(ledger.log, ledger.entries, head)
    assert list(evidence) == [evidence_key(record)] + [
        evidence_key(entry) for entry in ledger.entries[1:3]
    ]
    position = ordering_mod.prove_position(
        record, ordering_mod.evidence_for(evidence, record), ledger.trusted(head)
    )
    assert position is not None and position.index == 0
    # Evidence that carries a logged entry with other content proves nothing.
    _, rival = identity("rival.example.com")
    unrelated = common_mod.base_credential(rival, "VouchExampleRecord", {"id": "y"})
    forged = dict(evidence[evidence_key(record)], entry=unrelated)
    assert ordering_mod.prove_position(record, forged, ledger.trusted(head)) is None


def _round():
    convenor_kp, convenor = identity("convenor.example.org")
    a_kp, a = identity("lab-a.example.com")
    b_kp, b = identity("lab-b.example.com")
    descriptor = open_round(
        convenor,
        round_id="r-4",
        participants=[a.get_did(), b.get_did()],
        schema={"m": "x"},
        closing_index=5,
        reveal_index=20,
        predicate=disclosure_mod.PREDICATE_MAXIMUM,
    )
    keys = {a.get_did(): a_kp.public_key_jwk, b.get_did(): b_kp.public_key_jwk}
    return convenor_kp, descriptor, a, b, keys


def test_a_second_form_of_a_commitment_is_not_a_second_commitment():
    convenor_kp, descriptor, a, b, keys = _round()
    ca = commit_measurement(a, descriptor=descriptor, value=50.0, blinding=b"A" * 16)
    cb = commit_measurement(b, descriptor=descriptor, value=1.0, blinding=b"B" * 16)
    ledger = Ledger()
    for record in (ca, cb, second_form(ca)):
        ledger.append(record)
    ledger.filler(3)
    ra = reveal_measurement(a, descriptor=descriptor, value=50.0, blinding=b"A" * 16)
    rb = reveal_measurement(b, descriptor=descriptor, value=1.0, blinding=b"B" * 16)
    ledger.append(ra)
    ledger.append(rb)
    head = ledger.head()
    state = collect_round(
        descriptor,
        commitments=[ca, cb, second_form(ca)],
        reveals=[ra, rb],
        participant_public_keys=keys,
        convenor_public_key=convenor_kp.public_key_jwk,
        log=ledger.trusted(head),
        evidence=scan_evidence(ledger.log, ledger.entries, head),
    )
    assert state.states[a.get_did()] == disclosure_mod.STATE_REVEALED
    assert disclosure_mod.REASON_DUPLICATE_COMMITMENT not in state.reasons
    assert disclosure_mod.evaluate_predicate(descriptor, state)["result"] == a.get_did()
    # The descriptor binds by content too.
    assert disclosure_mod.descriptor_digest(descriptor) == disclosure_mod.descriptor_digest(
        second_form(descriptor)
    )


def test_an_objection_covers_every_form_of_a_registration():
    operator_kp, operator = identity("operator.example.com")
    board_kp, board = identity("safety-board.example.org")
    opened = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(hours=2)
    registration = register_step(
        operator,
        step_id="step-7",
        configuration={"model": "m-7"},
        evaluation_plan={"evaluations": ["cyber"]},
        min_seconds=3600,
        objection_authorities=[board.get_did()],
        opens_at=opened,
    )
    other = second_form(registration)
    assert prereg_mod.registration_digest(registration) == prereg_mod.registration_digest(other)
    objection = object_to_step(board, registration=registration, reason_code="unsafe-plan")
    for shown in (registration, other):
        decision = decide_admission(
            issue_execution(operator, registration=shown),
            shown,
            {"model": "m-7"},
            operator_kp.public_key_jwk,
            objections=[objection],
            objection_public_keys={board.get_did(): board_kp.public_key_jwk},
            now=datetime.now(timezone.utc) + timedelta(hours=2),
            first_seen=opened,
        )
        assert not decision.admitted
        assert decision.reason in (prereg_mod.REASON_OBJECTED, prereg_mod.REASON_INVALID_PROOF)


def test_a_second_form_of_the_shown_policy_does_not_supersede_it():
    operator_kp, operator = identity("operator.example.com")
    evaluator_kp, evaluator = identity("evaluator.example.org")
    policy = publish_policy(
        operator, commit_policy([Threshold("cyber", "cyber-uplift", ">=", 0.40, "halt")])
    )
    m = measurement_record(
        evaluator, measurement="cyber-uplift", value=0.1, subject_of_measurement="model-x"
    )
    ledger = Ledger()
    for entry in (policy, second_form(policy), m):
        ledger.append(entry)
    head = ledger.head()
    assert (
        check_ordering(
            policy,
            m,
            operator_kp.public_key_jwk,
            evaluator_kp.public_key_jwk,
            log=ledger.trusted(head),
            log_entries=ledger.entries,
            operator_did=operator.get_did(),
        )
        == []
    )


def test_census_load_pace_and_dispute_digests_ignore_the_proof_form():
    operator_kp, operator = identity("operator.example.com")
    _, device = identity("device.example.com")
    enrollment = enroll_device(
        operator, device_did=device.get_did(), device_id="SN-1", hardware_attestation={"q": 1}
    )
    assert census_mod._enrollment_leaf(enrollment) == census_mod._enrollment_leaf(
        second_form(enrollment)
    )
    record = {"type": "VouchLoadAuthorization", "weightIdentifier": "urn:vouch:weights:x"}
    signed = common_mod.attach_proof(dict(record), operator)
    assert load_auth_mod.authorization_digest(record) == load_auth_mod.authorization_digest(signed)
    epoch = {"type": "VouchPaceEpoch", "epoch": 3, "paceLambda": 0.5}
    assert pace_mod.epoch_digest(epoch) == pace_mod.epoch_digest(
        common_mod.attach_proof(dict(epoch), operator)
    )
    receipt = build_state_receipt(
        operator,
        agent="did:web:agent.example.com",
        interaction_id="i",
        action="x",
        result="success",
    )
    assert dispute_digest(receipt) == dispute_digest(second_form(receipt))


def _escrowed():
    escrow_kp, escrow_signer = identity("escrow.example.com")
    escrow = LocalEscrow(escrow_signer)
    _, agent = identity("agent.example.com")
    now = datetime.now(timezone.utc).replace(microsecond=0)
    intent = {"action": "transfer_funds", "target": "account:9911", "resource": "/v1/xfer"}
    justification = build_justification(
        intent,
        [evidence_anchor("asked", ref="m1", evidence={"t": "move"}, anchor_type="user_message")],
        commitment_level=4,
    )
    receipt = escrow.deposit(
        agent_did=agent.get_did(),
        committed_digest=justification_digest(justification),
        deposited_at=now,
    )
    return escrow_kp, escrow_signer, agent, intent, justification, receipt, now


def test_an_escrow_receipt_counts_once_in_any_form():
    escrow_kp, escrow_signer, agent, intent, justification, receipt, now = _escrowed()
    escrow_key = escrow_kp.public_key_jwk
    ok, _ = verify_escrow_receipt(receipt, escrow_key)
    assert ok
    # Both forms of one receipt verify; a proof @context that is not the
    # receipt's own is refused.
    assert receipt["proof"]["@context"] == receipt["@context"]
    assert verify_escrow_receipt(second_form(receipt), escrow_key)[0]
    assert verify_escrow_receipt(odd_context(receipt), escrow_key) == (False, None)
    # The escrow signs the same receipt again later: same content, so the same receipt.
    resigned = dict(receipt)
    resigned["proof"] = data_integrity.build_proof(
        {k: v for k, v in receipt.items() if k != "proof"},
        common_mod.raw_priv(escrow_signer),
        escrow_signer.verification_method_id(),
        # One second after the receipt's own proof, which the clock set at
        # signing time: `now + 1s` can be that very second, and then both
        # signatures are the same.
        created=datetime.fromisoformat(receipt["proof"]["created"].replace("Z", "+00:00"))
        + timedelta(seconds=1),
    )
    assert resigned["proof"]["proofValue"] != receipt["proof"]["proofValue"]
    assert verify_escrow_receipt(resigned, escrow_key)[0]
    pulse = (now - timedelta(seconds=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
    used = set()
    first = sign_reasoned_action(
        agent,
        intent=intent,
        justification=justification,
        escrow_receipt=receipt,
        valid_from=now,
        sealed_at=now,
    )
    again = sign_reasoned_action(
        agent,
        intent=intent,
        justification=justification,
        escrow_receipt=resigned,
        valid_from=now + timedelta(seconds=10),
        sealed_at=now,
    )
    assert (
        verify_intent_freshness(
            first,
            TIER_CRITICAL,
            pulse,
            escrow_public_key=escrow_key,
            now=now,
            consumed_receipts=used,
        )
        is None
    )
    reused = verify_intent_freshness(
        again,
        TIER_CRITICAL,
        pulse,
        escrow_public_key=escrow_key,
        now=now + timedelta(seconds=10),
        consumed_receipts=used,
    )
    assert reused is not None and reused.startswith("intent_seal_reused")


# ---------------------------------------------------------------------------
# M1: a one-time seed committed before the period, and the verifier's own scan
# ---------------------------------------------------------------------------


def _fleet(magnitudes, period=PERIOD):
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
    records = []
    handles = [workload_commitment("run-%d" % i, secrets.token_bytes(16)) for i in magnitudes]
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
        records.append(record)
    keys = {s.get_did(): kp.public_key_jwk for kp, s in devices}
    return dict(
        operator_kp=operator_kp,
        operator=operator,
        devices=devices,
        accounting=accounting,
        openings=build_openings(accounting, per_record),
        records=records,
        keys=keys,
        census=census,
        per_record=per_record,
    )


def _sampled(fleet, seed_root, size):
    return attest_restraint(
        fleet["operator"],
        fleet["accounting"],
        ceiling=100,
        quota=10**6,
        mode=restraint_mod.MODE_SAMPLED,
        seed_root=seed_root,
        sample_size=size,
        openings=fleet["openings"],
    )


def _verify(fleet, attestation, ledger, head, seed, policy=None):
    return verify_restraint(
        attestation,
        fleet["operator_kp"].public_key_jwk,
        fleet["accounting"],
        policy=policy or RestraintPolicy(min_sample_fraction=0.5),
        sample_seed=seed,
        log=ledger.trusted(head),
        log_entries=ledger.entries,
        device_public_keys=fleet["keys"],
    )


def test_a_committed_one_time_seed_draws_the_sample():
    fleet = _fleet([10, 20, 30, 40])
    seed = restraint_mod.new_sample_seed()
    ledger = Ledger()
    ledger.append(restraint_mod.seed_commitment(seed, period=PERIOD))
    for record in fleet["records"]:
        ledger.append(record)
    ledger.append(restraint_mod.seed_reveal(seed, period=PERIOD))
    head = ledger.head()
    derived = restraint_mod.sample_seed_for(
        seed, period=PERIOD, period_root=fleet["accounting"].period_root()
    )
    attestation = _sampled(fleet, derived, 2)
    result = _verify(fleet, attestation, ledger, head, seed)
    assert result == [] and result.seed_basis == restraint_mod.SEED_VERIFIER
    # Entries appended after the records do not move the sample: the head is not an input.
    ledger.filler(5)
    later = ledger.head()
    assert _verify(fleet, attestation, ledger, later, seed) == []


def test_a_seed_must_be_long_and_committed_before_the_period():
    fleet = _fleet([10, 20, 30, 40])
    with pytest.raises(common_mod.PacingError):
        restraint_mod.seed_commitment("short-seed", period=PERIOD)
    seed = restraint_mod.new_sample_seed()
    derived = restraint_mod.sample_seed_for(
        seed, period=PERIOD, period_root=fleet["accounting"].period_root()
    )
    attestation = _sampled(fleet, derived, 2)
    # No commitment in the log.
    bare = Ledger()
    for record in fleet["records"]:
        bare.append(record)
    assert restraint_mod.REASON_SEED_NOT_COMMITTED in _verify(
        fleet, attestation, bare, bare.head(), seed
    )
    # The commitment logged after the first record.
    late = Ledger()
    late.append(fleet["records"][0])
    late.append(restraint_mod.seed_commitment(seed, period=PERIOD))
    for record in fleet["records"][1:]:
        late.append(record)
    assert restraint_mod.REASON_SEED_COMMITTED_LATE in _verify(
        fleet, attestation, late, late.head(), seed
    )
    # A commitment to the same seed for another period.
    other = Ledger()
    other.append(restraint_mod.seed_commitment(seed, period=PERIOD))
    for record in fleet["records"]:
        other.append(record)
    assert restraint_mod.REASON_SEED_NOT_COMMITTED in _verify(
        _fleet_for_period(fleet, "2027-Q1"), attestation, other, other.head(), seed
    )


def _fleet_for_period(fleet, period):
    view = dict(fleet)
    view["accounting"] = PeriodAccounting(census=fleet["census"], period=period)
    return view


def test_a_seed_committed_for_an_earlier_period_is_refused():
    fleet = _fleet([10, 20, 30, 40])
    seed = restraint_mod.new_sample_seed()
    ledger = Ledger()
    ledger.append(restraint_mod.seed_commitment(seed, period="2026-Q3"))
    ledger.filler(2)
    ledger.append(restraint_mod.seed_commitment(seed, period=PERIOD))
    for record in fleet["records"]:
        ledger.append(record)
    head = ledger.head()
    derived = restraint_mod.sample_seed_for(
        seed, period=PERIOD, period_root=fleet["accounting"].period_root()
    )
    assert restraint_mod.REASON_SEED_REUSED in _verify(
        fleet, _sampled(fleet, derived, 2), ledger, head, seed
    )
    # A copy of the commitment under another period logged afterwards changes nothing.
    fresh = restraint_mod.new_sample_seed()
    honest = Ledger()
    honest.append(restraint_mod.seed_commitment(fresh, period=PERIOD))
    for record in fleet["records"]:
        honest.append(record)
    honest.append(restraint_mod.seed_reveal(fresh, period=PERIOD))
    honest.append(restraint_mod.seed_commitment(fresh, period="2027-Q1"))
    derived = restraint_mod.sample_seed_for(
        fresh, period=PERIOD, period_root=fleet["accounting"].period_root()
    )
    assert _verify(fleet, _sampled(fleet, derived, 2), honest, honest.head(), fresh) == []


def test_a_seed_fixed_in_the_policy_is_refused_when_it_is_the_only_seed():
    fleet = _fleet([10, 20])
    fixed = "a-seed-written-into-a-config-file-long-ago"
    policy = RestraintPolicy(sample_seed=fixed, min_sample_fraction=0.5)
    assert policy.sample_seed == fixed
    reasons = verify_restraint(
        _sampled(fleet, fixed, 1),
        fleet["operator_kp"].public_key_jwk,
        fleet["accounting"],
        policy=policy,
    )
    assert restraint_mod.REASON_SEED_STATIC in reasons


def test_the_period_is_read_from_the_verifiers_own_scan():
    fleet = _fleet([10, 10, 10, 90])
    seed = restraint_mod.new_sample_seed()
    last_device, last = fleet["devices"][3], fleet["records"][3]
    # A second, different record for the last device, logged too.
    other, _ = work_record(
        last_device[1],
        census_commitment=fleet["census"].commitment_digest,
        period=PERIOD,
        workload=workload_commitment("run-x", secrets.token_bytes(16)),
        magnitude=1,
    )
    ledger = Ledger()
    ledger.append(restraint_mod.seed_commitment(seed, period=PERIOD))
    for record in fleet["records"] + [other]:
        ledger.append(record)
    head = ledger.head()
    derived = restraint_mod.sample_seed_for(
        seed, period=PERIOD, period_root=fleet["accounting"].period_root()
    )
    reasons = _verify(fleet, _sampled(fleet, derived, 2), ledger, head, seed)
    assert restraint_mod.REASON_DUPLICATE_RECORD in reasons
    # The same record appended again, a second form, and a record that does not
    # verify are not records of the period and change nothing.
    noise = Ledger()
    noise.append(restraint_mod.seed_commitment(seed, period=PERIOD))
    for record in fleet["records"]:
        noise.append(record)
    noise.append(restraint_mod.seed_reveal(seed, period=PERIOD))
    junk = copy.deepcopy(last)
    junk["credentialSubject"]["workload"] = "uJUNK"
    for entry in (last, second_form(last), junk):
        noise.append(entry)
    assert _verify(fleet, _sampled(fleet, derived, 2), noise, noise.head(), seed) == []
    # An operator view that leaves the last record out does not match the scan.
    partial = PeriodAccounting(census=fleet["census"], period=PERIOD)
    for (kp, _), record in zip(fleet["devices"][:3], fleet["records"][:3]):
        partial.add_record(record, kp.public_key_jwk)
    partial.add_absence(
        census_mod.decommission_device(
            fleet["operator"], device_did=last_device[1].get_did(), period=PERIOD, reason="off"
        ),
        fleet["operator_kp"].public_key_jwk,
    )
    openings = {
        handle: value
        for handle, value in fleet["openings"].items()
        if handle in partial.workload_aggregates()
    }
    hidden = restraint_mod.sample_seed_for(seed, period=PERIOD, period_root=partial.period_root())
    claim = attest_restraint(
        fleet["operator"],
        partial,
        ceiling=100,
        quota=10**6,
        mode=restraint_mod.MODE_SAMPLED,
        seed_root=hidden,
        sample_size=2,
        openings=openings,
    )
    assert restraint_mod.REASON_PERIOD_ROOT_MISMATCH in _verify(
        fleet, claim, noise, noise.head(), seed
    )


def test_a_scan_that_does_not_hash_to_the_head_is_refused():
    fleet = _fleet([10, 20])
    seed = restraint_mod.new_sample_seed()
    ledger = Ledger()
    ledger.append(restraint_mod.seed_commitment(seed, period=PERIOD))
    for record in fleet["records"]:
        ledger.append(record)
    head = ledger.head()
    derived = restraint_mod.sample_seed_for(
        seed, period=PERIOD, period_root=fleet["accounting"].period_root()
    )
    edited = list(ledger.entries)
    edited[1] = secrets.token_hex(8)
    assert verify_restraint(
        _sampled(fleet, derived, 1),
        fleet["operator_kp"].public_key_jwk,
        fleet["accounting"],
        sample_seed=seed,
        log=ledger.trusted(head),
        log_entries=edited,
        device_public_keys=fleet["keys"],
    ) == [ordering_mod.REASON_LOG_SCAN_MISMATCH]
    with pytest.raises(common_mod.PacingError):
        verify_restraint(
            _sampled(fleet, derived, 1),
            fleet["operator_kp"].public_key_jwk,
            fleet["accounting"],
            sample_seed=seed,
            log=ledger.trusted(head),
            log_entries=ledger.entries,
        )


def test_the_sample_follows_the_seed_not_the_operator():
    fleet = _fleet([10, 10, 10, 10, 10, 9000])
    heavy = fleet["records"][5]["credentialSubject"]["workload"]
    workloads = list(fleet["accounting"].workload_aggregates())
    for _ in range(200):
        seed = restraint_mod.new_sample_seed()
        derived = restraint_mod.sample_seed_for(
            seed, period=PERIOD, period_root=fleet["accounting"].period_root()
        )
        if heavy in sample_workloads(derived, workloads, 3):
            break
    ledger = Ledger()
    ledger.append(restraint_mod.seed_commitment(seed, period=PERIOD))
    for record in fleet["records"]:
        ledger.append(record)
    ledger.append(restraint_mod.seed_reveal(seed, period=PERIOD))
    head = ledger.head()
    caught = _verify(fleet, _sampled(fleet, derived, 3), ledger, head, seed)
    assert restraint_mod.REASON_CEILING_EXCEEDED in caught
    # A sample drawn from any other seed does not match.
    ground = next(
        "uoperator-%d" % n
        for n in range(10000)
        if heavy not in sample_workloads("uoperator-%d" % n, workloads, 3)
    )
    assert restraint_mod.REASON_SEED_MISMATCH in _verify(
        fleet, _sampled(fleet, ground, 3), ledger, head, seed
    )


# ---------------------------------------------------------------------------
# L1, L2, L3: red line ordering from the verifier's scan, every operator key,
# and nothing past the verifier's head
# ---------------------------------------------------------------------------


def test_a_measurement_appended_again_counts_at_its_first_index():
    operator_kp, operator = identity("operator.example.com")
    evaluator_kp, evaluator = identity("evaluator.example.org")
    lax_terms = [Threshold("cyber", "cyber-uplift", ">=", 0.90, "halt")]
    l1 = publish_policy(operator, commit_policy(lax_terms))
    strict = publish_policy(
        operator, commit_policy([Threshold("cyber", "cyber-uplift", ">=", 0.40, "halt")])
    )
    m = measurement_record(
        evaluator, measurement="cyber-uplift", value=0.52, subject_of_measurement="model-x"
    )
    l2 = publish_policy(operator, commit_policy(lax_terms))
    ledger = Ledger()
    for entry in (l1, strict, m, l2, m):
        ledger.append(entry)
    head = ledger.head()
    result = check_ordering(
        l2,
        m,
        operator_kp.public_key_jwk,
        evaluator_kp.public_key_jwk,
        log=ledger.trusted(head),
        log_entries=ledger.entries,
        operator_did=operator.get_did(),
    )
    assert result == [redline_mod.REASON_ORDER_VIOLATION]
    with pytest.raises(TypeError):
        check_ordering(
            l2,
            m,
            operator_kp.public_key_jwk,
            evaluator_kp.public_key_jwk,
            log=ledger.trusted(head),
            policy_evidence=log_evidence(ledger.log, 3, head),
        )


def test_a_policy_under_any_key_of_the_operator_supersedes():
    operator_kp, operator = identity("operator.example.com")
    evaluator_kp, evaluator = identity("evaluator.example.org")
    second_kp = generate_identity(domain="operator.example.com")
    second_key = Signer(private_key=second_kp.private_key_jwk, did=operator.get_did())
    lax = publish_policy(
        operator, commit_policy([Threshold("cyber", "cyber-uplift", ">=", 0.90, "halt")])
    )
    strict = publish_policy(
        second_key, commit_policy([Threshold("cyber", "cyber-uplift", ">=", 0.40, "halt")])
    )
    m = measurement_record(
        evaluator, measurement="cyber-uplift", value=0.52, subject_of_measurement="model-x"
    )
    ledger = Ledger()
    for entry in (lax, strict, m):
        ledger.append(entry)
    head = ledger.head()
    keys = [operator_kp.public_key_jwk, second_kp.public_key_jwk]
    common = dict(
        log=ledger.trusted(head), log_entries=ledger.entries, operator_did=operator.get_did()
    )
    assert check_ordering(
        lax, m, None, evaluator_kp.public_key_jwk, operator_public_keys=keys, **common
    ) == [redline_mod.REASON_SUPERSEDED]
    assert (
        check_ordering(
            strict, m, None, evaluator_kp.public_key_jwk, operator_public_keys=keys, **common
        )
        == []
    )
    # The one-key shorthand still works, and sees only its own key.
    assert (
        check_ordering(lax, m, operator_kp.public_key_jwk, evaluator_kp.public_key_jwk, **common)
        == []
    )
    with pytest.raises(common_mod.PacingError):
        check_ordering(lax, m, None, evaluator_kp.public_key_jwk, **common)


def test_nothing_past_the_verifiers_head_is_proven():
    _, signer = identity("issuer.example.com")
    record = common_mod.base_credential(signer, "VouchExampleRecord", {"id": "late"})
    ledger = Ledger()
    ledger.filler(3)
    verifier_head = ledger.head()
    ledger.append(record)
    later_head = ledger.head()
    trusted = ledger.trusted(verifier_head)
    beyond = log_evidence(ledger.log, 3, later_head, trusted_head=verifier_head)
    assert ordering_mod.prove_position(record, beyond, trusted) is None
    assert trusted.consistent_with_head(later_head, beyond.get("consistencyProof")) is False
    # A head of size 0 pins nothing.
    empty = Ledger()
    empty_trusted = empty.trusted(empty.head())
    assert empty_trusted.head_failure() == ordering_mod.REASON_TRUSTED_HEAD_EMPTY
    assert ordering_mod.read_log(empty_trusted, [])[1] == ordering_mod.REASON_TRUSTED_HEAD_EMPTY


# ---------------------------------------------------------------------------
# M2: each signed receipt counts once
# ---------------------------------------------------------------------------


AGENT = "did:web:agent.example.com"


def _relying_party():
    keypair, signer = identity("rp.example.com")
    return keypair, signer


def test_the_ledger_counts_each_receipt_once():
    keypair, rp = _relying_party()
    ledger = ReputationLedger(
        resolver=lambda did: keypair.public_key_jwk if did == rp.get_did() else None
    )
    for index in range(9):
        assert ledger.append(
            build_state_receipt(
                rp, agent=AGENT, interaction_id="f%d" % index, action="x", result="failure"
            )
        )
    good = build_state_receipt(rp, agent=AGENT, interaction_id="ok", action="x", result="success")
    assert ledger.append(good) is True
    before = ledger.score(AGENT).dimensions[RELIABILITY]
    for _ in range(50):
        assert ledger.append(good) is False
    assert ledger.append(second_form(good)) is False
    same_id = build_state_receipt(
        rp, agent=AGENT, interaction_id="ok2", action="x", result="success"
    )
    same_id["id"] = good["id"]
    same_id["proof"] = data_integrity.build_proof(
        {k: v for k, v in same_id.items() if k != "proof"},
        common_mod.raw_priv(rp),
        rp.verification_method_id(),
    )
    assert ledger.append(same_id) is False
    assert ledger.count(AGENT) == 10
    assert ledger.score(AGENT).dimensions[RELIABILITY] == before


def test_aggregation_counts_each_receipt_once():
    _, rp = _relying_party()
    failures = [
        build_state_receipt(rp, agent=AGENT, interaction_id="f%d" % i, action="x", result="failure")
        for i in range(9)
    ]
    good = build_state_receipt(rp, agent=AGENT, interaction_id="ok", action="x", result="success")
    honest = aggregate_receipts(failures + [good], agent=AGENT)
    padded = aggregate_receipts(failures + [good] * 100 + [second_form(good)], agent=AGENT)
    assert padded.count == honest.count == 10
    assert padded.dimensions == honest.dimensions


def test_an_upheld_dispute_excludes_only_the_receipt_it_names():
    keypair, rp = _relying_party()
    other_kp, other_rp = identity("other-rp.example.com")
    keys = {rp.get_did(): keypair.public_key_jwk, other_rp.get_did(): other_kp.public_key_jwk}
    ledger = ReputationLedger(resolver=keys.get)
    good = build_state_receipt(rp, agent=AGENT, interaction_id="ok", action="x", result="success")
    bad = build_state_receipt(
        other_rp, agent=AGENT, interaction_id="no", action="x", result="failure"
    )
    bad["id"] = good["id"]
    bad["proof"] = data_integrity.build_proof(
        {k: v for k, v in bad.items() if k != "proof"},
        common_mod.raw_priv(other_rp),
        other_rp.verification_method_id(),
    )
    assert ledger.append(good) and ledger.append(bad)
    challenger_kp, challenger = identity("challenger.example.com")
    arbiter_kp, arbiter = identity("arbiter.example.com")
    dispute = build_dispute(challenger, receipt=bad, reason="never happened")
    resolution = build_dispute_resolution(arbiter, dispute=dispute, upheld=True)
    assert ledger.apply_resolution(resolution, arbiter_kp.public_key_jwk) is True
    assert ledger.receipts(AGENT) == [good]


# ---------------------------------------------------------------------------
# L4, L5: audit trail lines and files
# ---------------------------------------------------------------------------


def _trail(tmp_path):
    path = str(tmp_path / "trail.jsonl")
    trail = at.AuditTrail(path)
    trail.append("login", actor="did:web:agent.example.com", decision="denied")
    trail.append("read", actor="did:web:agent.example.com")
    return path


def _rewrite_line(path, index, change):
    with open(path, "r", encoding="utf-8") as handle:
        lines = handle.read().split("\n")
    lines[index] = change(lines[index])
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines))


@pytest.mark.parametrize(
    "change",
    [
        lambda line: line[:-1] + ', "note": "added later"}',
        lambda line: line.replace(
            '"decision": "denied"', '"decision": "approved", "decision": "denied"'
        ),
        lambda line: line.replace(": ", ":"),
        lambda line: line + " ",
    ],
)
def test_every_trail_line_must_be_the_canonical_form_of_its_entry(tmp_path, change):
    path = _trail(tmp_path)
    _rewrite_line(path, 0, change)
    with pytest.raises(ValueError, match="entry_malformed"):
        at.AuditTrail(path)
    with pytest.raises(ValueError, match="entry_malformed"):
        at.load_trail(path)


def test_a_writer_refuses_a_line_changed_behind_it(tmp_path):
    path = _trail(tmp_path)
    writer = at.AuditTrail(path)
    _rewrite_line(path, 0, lambda line: line[:-1] + ', "approvedBy": "did:web:cfo.example.com"}')
    with pytest.raises(ValueError):
        writer.append("logout", actor="did:web:agent.example.com")


@pytest.mark.skipif(not hasattr(os, "geteuid"), reason="POSIX file ownership")
def test_a_trail_file_with_another_link_is_refused(tmp_path):
    path = _trail(tmp_path)
    writer = at.AuditTrail(path)
    other = str(tmp_path / "other-name.jsonl")
    os.link(path, other)
    with pytest.raises(ValueError, match="hard link"):
        at.AuditTrail(path)
    with pytest.raises(ValueError, match="hard link"):
        writer.append("logout", actor="did:web:agent.example.com")
    os.unlink(other)
    writer.append("logout", actor="did:web:agent.example.com")
    assert len(at.AuditTrail(path)) == 3


@pytest.mark.skipif(not hasattr(os, "geteuid"), reason="POSIX file ownership")
def test_a_trail_file_owned_by_someone_else_is_refused(tmp_path, monkeypatch):
    path = _trail(tmp_path)
    writer = at.AuditTrail(path)
    real = os.geteuid()
    monkeypatch.setattr(at.os, "geteuid", lambda: real + 1)
    with pytest.raises(ValueError, match="another user"):
        at.AuditTrail(path)
    with pytest.raises(ValueError, match="another user"):
        writer.append("logout", actor="did:web:agent.example.com")


# ---------------------------------------------------------------------------
# L6: payee names and exact tallies
# ---------------------------------------------------------------------------


@pytest.fixture
def capped():
    keypair, principal = identity("principal.example.com")
    agent = "did:web:agent.example.com"
    credential = bud.build_budget_credential(
        principal,
        subject_did=agent,
        currency="USD",
        daily=100,
        per_counterparty={"acme.com": 50},
    )
    return bud.BudgetVerifier(credential, public_key=keypair.public_key_jwk, agent_did=agent)


@pytest.mark.parametrize("payee", ["acme.com..", "acme.com. .", "ACME.COM...", "acme。com.."])
def test_any_number_of_trailing_dots_names_the_same_payee(capped, payee):
    verdict = capped.check_payment(90, counterparty=payee, currency="USD")
    assert verdict.reasons == ["over_counterparty:acme.com:0+90>50"]


@pytest.mark.parametrize("payee", ["acme.com⠀", "⠀acme.com", "ac⠀me.com", "acme.com\U0001d159"])
def test_a_payee_with_a_blank_lookalike_is_refused(capped, payee):
    verdict = capped.check_payment(10, counterparty=payee, currency="USD")
    assert verdict.reasons == ["counterparty_invalid"]


def test_a_payee_name_over_the_length_cap_is_refused_before_normalising(capped, monkeypatch):
    calls = []
    real = bud.unicodedata.normalize
    monkeypatch.setattr(
        bud.unicodedata, "normalize", lambda form, text: calls.append(len(text)) or real(form, text)
    )
    verdict = capped.check_payment(10, counterparty="a" * 1025, currency="USD")
    assert verdict.reasons == ["counterparty_invalid"]
    assert calls == []
    assert capped.check_payment(10, counterparty="a" * 1024, currency="USD").allowed


def test_tallies_are_exact_past_28_digits(capped):
    payee = dict(counterparty="other.example", currency="USD")
    verdict = capped.check_payment(Decimal("100.0000000000000000000000000001"), **payee)
    assert not verdict.allowed and verdict.reasons[0].startswith("over_daily:")
    capped.record_payment(Decimal("99.9999999999999999999999999999"), counterparty="other.example")
    assert not capped.check_payment(Decimal("0.0000000000000000000000000002"), **payee).allowed
    assert capped.check_payment(Decimal("0.0000000000000000000000000001"), **payee).allowed
    with pytest.raises(ValueError):
        bud._amount("1E-31")
    assert bud._amount("1.000000000000000000000000000000000000") == Decimal(1)


def test_json_round_trip_keeps_every_trail_line(tmp_path):
    path = _trail(tmp_path)
    with open(path, "r", encoding="utf-8") as handle:
        for line in handle.read().splitlines():
            entry = at.AuditEntry.from_dict(json.loads(line))
            assert json.dumps(entry.to_dict()) == line
