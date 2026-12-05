"""Adversarial tests: log positions by signed form, complete scans, seed reveals, payees.

Each test drives an input that the earlier code accepted or mishandled and
checks that it is now refused or counted correctly, along with the honest path
that must keep working.
"""

import base64
import copy
import json
import secrets
from datetime import datetime, timedelta, timezone

import pytest

from vouch import Signer, generate_identity
from vouch.crypto import data_integrity, jcs
from vouch.profiles import budgets as bud
from vouch._limits import MAX_NESTING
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
    issue_execution,
    log_evidence,
    measurement_record,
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
from vouch.profiles.pacing import disclosure as disclosure_mod
from vouch.profiles.pacing import ordering as ordering_mod
from vouch.profiles.pacing import redline as redline_mod
from vouch.profiles.pacing import restraint as restraint_mod
from vouch.profiles.reputation.receipts import build_state_receipt
from vouch.profiles.reputation.disputes import build_dispute, build_dispute_resolution
from vouch.profiles.reputation.ledger import ReputationLedger, _whole_digest
from vouch.accountability.transparency import TransparencyLog, entry_digest, sign_tree_head

PERIOD = "2026-Q4"


def identity(domain):
    keypair = generate_identity(domain=domain)
    return keypair, Signer(private_key=keypair.private_key_jwk, did=keypair.did)


def with_proof_context(credential):
    """The same signed credential with the document's @context copied into its proof."""
    other = copy.deepcopy(credential)
    other["proof"]["@context"] = other["@context"]
    return other


def without_proof_context(credential):
    """The same signed credential without a proof @context (the form signed
    before proofs carried a copy of the document's)."""
    other = copy.deepcopy(credential)
    other["proof"].pop("@context", None)
    return other


def unsigned(credential):
    """The credential without its proof: a draft that was never signed."""
    return {key: value for key, value in credential.items() if key != "proof"}


def signed_again(credential, signer):
    """The same content with a fresh proof (a second signature over it)."""
    other = unsigned(credential)
    other["proof"] = data_integrity.build_proof(
        other,
        common_mod.raw_priv(signer),
        signer.verification_method_id(),
        created=datetime(2026, 1, 1, tzinfo=timezone.utc),
    )
    return other


class Ledger:
    """A log, the entries it holds in order, and the key that signs its heads."""

    def __init__(self, entries=()):
        self.keypair, self.signer = identity("log.example.org")
        self.log_id = "https://log.example.org/pacing"
        self.log = TransparencyLog()
        self.entries = []
        for entry in entries:
            self.append(entry)

    def append(self, entry):
        self.entries.append(entry)
        if isinstance(entry, (bytes, bytearray)) and len(entry) == 32:
            return self.log.append_digest(bytes(entry))
        return self.log.append(entry)

    def head(self, timestamp=None):
        if timestamp is None:
            return sign_tree_head(self.signer, self.log, log_id=self.log_id)
        return sign_tree_head(self.signer, self.log, log_id=self.log_id, timestamp=timestamp)

    def trusted(self, head=None):
        return TrustedLog(self.keypair.public_key_jwk, log_id=self.log_id, head=head)


# ---------------------------------------------------------------------------
# Position keys: a record's place comes from its signed form
# ---------------------------------------------------------------------------


def test_a_record_is_placed_by_its_signed_form():
    _, signer = identity("issuer.example.com")
    record = common_mod.base_credential(signer, "VouchExampleRecord", {"id": "x"})
    key = ordering_mod.position_key(record)
    # The proof @context form is the same signed record, so it shares the key.
    assert ordering_mod.position_key(with_proof_context(record)) == key
    assert ordering_mod.position_key(without_proof_context(record)) == key
    assert ordering_mod.signed_form(record) == without_proof_context(record)
    assert ordering_mod.signed_form(without_proof_context(record)) == without_proof_context(record)
    # A draft and a second signature over the same content are placed apart.
    assert ordering_mod.position_key(unsigned(record)) != key
    assert ordering_mod.position_key(signed_again(record, signer)) != key
    # All of them are still the same record by content.
    content = ordering_mod.content_key(record)
    for other in (with_proof_context(record), unsigned(record), signed_again(record, signer)):
        assert ordering_mod.content_key(other) == content
    # A proof @context that is not the document's is kept, so it never verifies.
    odd = copy.deepcopy(record)
    odd["proof"]["@context"] = ["https://example.org/other"]
    assert ordering_mod.position_key(odd) != key
    # The canonical JSON text of the record is the record.
    text = jcs.canonicalize(record).decode("utf-8")
    assert ordering_mod.position_key(text) == key


def test_evidence_for_a_draft_does_not_place_the_signed_record():
    _, signer = identity("issuer.example.com")
    record = common_mod.base_credential(signer, "VouchExampleRecord", {"id": "x"})
    ledger = Ledger([unsigned(record), with_proof_context(record)])
    head = ledger.head()
    log = ledger.trusted(head)
    draft = log_evidence(ledger.log, 0, head, entry=unsigned(record))
    shaped = log_evidence(ledger.log, 1, head, entry=with_proof_context(record))
    assert ordering_mod.prove_position(record, draft, log) is None
    assert ordering_mod.prove_position(record, shaped, log).index == 1
    assert ordering_mod.prove_position(record, [draft, shaped], log).index == 1
    assert ordering_mod.prove_position(unsigned(record), draft, log).index == 0
    found = scan_evidence(ledger.log, ledger.entries, head)
    assert found[ordering_mod.evidence_key(record)]["index"] == 1


# ---------------------------------------------------------------------------
# Red line: drafts and proof @context forms cannot hedge between policies
# ---------------------------------------------------------------------------


def _policies():
    operator_kp, operator = identity("operator.example.com")
    evaluator_kp, evaluator = identity("evaluator.example.org")
    lax = publish_policy(operator, commit_policy([Threshold("c", "uplift", ">=", 0.9, "halt")]))
    strict = publish_policy(operator, commit_policy([Threshold("c", "uplift", ">=", 0.4, "halt")]))
    measurement = measurement_record(
        evaluator, measurement="uplift", value=0.6, subject_of_measurement="model-x"
    )
    return operator_kp, operator, evaluator_kp, lax, strict, measurement


def _order(entries, policy, measurement, operator_kp, evaluator_kp, scan=None):
    ledger = Ledger(entries)
    return check_ordering(
        policy,
        measurement,
        operator_kp.public_key_jwk,
        evaluator_kp.public_key_jwk,
        log=ledger.trusted(ledger.head()),
        log_entries=scan if scan is not None else entries,
    )


def test_unsigned_policy_drafts_never_place_the_signed_policy():
    operator_kp, _, evaluator_kp, lax, strict, m = _policies()
    keys = (operator_kp, evaluator_kp)
    assert _order([unsigned(lax), unsigned(strict), m], lax, m, *keys) == [
        ordering_mod.REASON_LOG_EVIDENCE_INVALID
    ]
    assert _order([unsigned(lax), unsigned(strict), m, lax], lax, m, *keys) == [
        redline_mod.REASON_ORDER_VIOLATION
    ]
    # A draft of the strict policy logged first does not hide the signed one.
    assert _order([unsigned(strict), lax, strict, m], lax, m, *keys) == [
        redline_mod.REASON_SUPERSEDED
    ]
    assert _order([lax, m], lax, m, *keys) == []


def test_policies_logged_with_a_proof_context_count_as_policies():
    operator_kp, _, evaluator_kp, lax, strict, m = _policies()
    keys = (operator_kp, evaluator_kp)
    shaped_lax, shaped_strict = with_proof_context(lax), with_proof_context(strict)
    assert _order([shaped_lax, shaped_strict, m], lax, m, *keys) == [redline_mod.REASON_SUPERSEDED]
    assert _order([lax, shaped_strict, m], lax, m, *keys) == [redline_mod.REASON_SUPERSEDED]
    # The shaped form places the policy, and on its own the shown policy holds.
    assert _order([shaped_lax, m], lax, m, *keys) == []


def test_the_shown_policy_signed_again_is_the_same_policy():
    operator_kp, operator = identity("operator.example.com")
    evaluator_kp, evaluator = identity("evaluator.example.org")
    lax = publish_policy(operator, commit_policy([Threshold("c", "uplift", ">=", 0.9, "halt")]))
    m = measurement_record(evaluator, measurement="uplift", value=0.6, subject_of_measurement="x")
    again = signed_again(lax, operator)
    assert _order([lax, again, m], lax, m, operator_kp, evaluator_kp) == []


# ---------------------------------------------------------------------------
# Disclosure: drafts and proof @context forms of commitments
# ---------------------------------------------------------------------------


def _round():
    a_kp, a = identity("lab-a.example.com")
    b_kp, b = identity("lab-b.example.com")
    convenor_kp, convenor = identity("convenor.example.org")
    descriptor = open_round(
        convenor,
        round_id="r1",
        participants=[a.get_did(), b.get_did()],
        schema={"m": "x"},
        closing_index=5,
        reveal_index=20,
        predicate=disclosure_mod.PREDICATE_MAXIMUM,
    )
    keys = {a.get_did(): a_kp.public_key_jwk, b.get_did(): b_kp.public_key_jwk}
    return a, b, convenor_kp, descriptor, keys


def _collect(descriptor, keys, convenor_kp, logged, commitments, reveals):
    entries = list(logged)
    while len(entries) < 6:
        entries.append(secrets.token_hex(8))
    entries += reveals
    ledger = Ledger(entries)
    head = ledger.head()
    return collect_round(
        descriptor,
        commitments=commitments,
        reveals=reveals,
        participant_public_keys=keys,
        convenor_public_key=convenor_kp.public_key_jwk,
        log=ledger.trusted(head),
        evidence=scan_evidence(ledger.log, entries, head),
    )


def test_commitment_drafts_leave_the_participant_without_a_commitment():
    a, b, convenor_kp, descriptor, keys = _round()
    a10 = commit_measurement(a, descriptor=descriptor, value=10.0, blinding=b"A" * 16)
    a90 = commit_measurement(a, descriptor=descriptor, value=90.0, blinding=b"A" * 16)
    cb = commit_measurement(b, descriptor=descriptor, value=50.0, blinding=b"B" * 16)
    reveals = [
        reveal_measurement(b, descriptor=descriptor, value=50.0, blinding=b"B" * 16),
        reveal_measurement(a, descriptor=descriptor, value=90.0, blinding=b"A" * 16),
    ]
    logged = [unsigned(a10), unsigned(a90), cb]
    for shown in ([unsigned(a10), unsigned(a90), cb, a90], [cb, a90]):
        state = _collect(descriptor, keys, convenor_kp, logged, shown, reveals)
        assert state.states[a.get_did()] == disclosure_mod.STATE_NOT_COMMITTED
        assert a.get_did() not in state.revealed
        assert disclosure_mod.evaluate_predicate(descriptor, state)["result"] == b.get_did()


def test_commitments_logged_with_a_proof_context_count_as_commitments():
    a, b, convenor_kp, descriptor, keys = _round()
    a10 = commit_measurement(a, descriptor=descriptor, value=10.0, blinding=b"A" * 16)
    a90 = commit_measurement(a, descriptor=descriptor, value=90.0, blinding=b"A" * 16)
    cb = commit_measurement(b, descriptor=descriptor, value=50.0, blinding=b"B" * 16)
    reveals = [
        reveal_measurement(b, descriptor=descriptor, value=50.0, blinding=b"B" * 16),
        reveal_measurement(a, descriptor=descriptor, value=90.0, blinding=b"A" * 16),
    ]
    shaped = [with_proof_context(a10), with_proof_context(a90)]
    state = _collect(descriptor, keys, convenor_kp, shaped + [cb], shaped + [cb, a90], reveals)
    assert state.states[a.get_did()] == disclosure_mod.STATE_DISQUALIFIED
    assert disclosure_mod.REASON_DUPLICATE_COMMITMENT in state.reasons
    # One shaped commitment on its own is a commitment, and its reveal counts.
    state = _collect(descriptor, keys, convenor_kp, [shaped[1], cb], [a90, cb], reveals)
    assert state.states[a.get_did()] == disclosure_mod.STATE_REVEALED
    assert state.revealed[a.get_did()] == 90.0


# ---------------------------------------------------------------------------
# Pre-registration: the window opens when the signed registration is logged
# ---------------------------------------------------------------------------


def test_the_challenge_window_opens_when_the_signed_registration_is_logged():
    operator_kp, operator = identity("operator.example.com")
    _, board = identity("board.example.org")
    t0 = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(hours=2)
    now = datetime.now(timezone.utc)
    configuration = {"model": "m-7", "compute": 1e25}
    registration = register_step(
        operator,
        step_id="s7",
        configuration=configuration,
        evaluation_plan={"evaluations": ["cyber"]},
        min_seconds=3600,
        objection_authorities=[board.get_did()],
        opens_at=t0,
    )
    registration = unsigned(registration)
    registration["proof"] = data_integrity.build_proof(
        unsigned(registration),
        common_mod.raw_priv(operator),
        operator.verification_method_id(),
        created=t0,
    )
    execution = issue_execution(operator, registration=registration)
    ledger = Ledger()
    ledger.append(unsigned(registration))
    early = ledger.head(timestamp=t0 + timedelta(seconds=1))
    ledger.append(registration)
    late = ledger.head(timestamp=now)
    log = ledger.trusted(late)
    draft = log_evidence(ledger.log, 0, early, trusted_head=late, entry=unsigned(registration))
    signed = log_evidence(ledger.log, 1, late, entry=registration)
    alone = decide_admission(
        execution,
        registration,
        configuration,
        operator_kp.public_key_jwk,
        now=now,
        log=log,
        registration_evidence=draft,
    )
    assert not alone.admitted and alone.reason == ordering_mod.REASON_LOG_EVIDENCE_INVALID
    both = decide_admission(
        execution,
        registration,
        configuration,
        operator_kp.public_key_jwk,
        now=now,
        log=log,
        registration_evidence=[draft, signed],
    )
    assert not both.admitted
    assert both.window_opens_at >= now.replace(microsecond=0)


# ---------------------------------------------------------------------------
# Complete scans: an entry the verifier cannot read is never passed over
# ---------------------------------------------------------------------------


def test_a_scan_marks_entries_it_cannot_read():
    operator_kp, _, evaluator_kp, lax, strict, m = _policies()
    text = json.dumps(strict)
    canonical = jcs.canonicalize(strict).decode("utf-8")
    ledger = Ledger([lax, entry_digest(strict), text, canonical, "plain", m])
    scan = ordering_mod.LogScan(
        ledger.trusted(ledger.head()),
        [lax, entry_digest(strict), text, canonical, "plain", m],
    )
    assert scan.opaque == (1, 2)
    assert scan.opaque_between(0, 5) and not scan.opaque_between(2, 5)
    assert scan.opaque_below(2) and not scan.opaque_below(1)


def test_red_line_refuses_a_scan_with_an_unreadable_entry_before_the_measurement():
    operator_kp, _, evaluator_kp, lax, strict, m = _policies()
    keys = (operator_kp, evaluator_kp)
    held = [lax, entry_digest(strict), m]
    assert _order([lax, strict, m], lax, m, *keys, scan=held) == [
        ordering_mod.REASON_LOG_SCAN_INCOMPLETE
    ]
    # A signed policy logged as JSON text that is not canonical.
    text = json.dumps(strict)
    assert _order([lax, text, m], lax, m, *keys) == [ordering_mod.REASON_LOG_SCAN_INCOMPLETE]
    # An earlier copy of the measurement held only by digest.
    assert _order([m, lax, m], lax, m, *keys, scan=[entry_digest(m), lax, m]) == [
        ordering_mod.REASON_LOG_SCAN_INCOMPLETE
    ]
    assert _order([m, lax, m], lax, m, *keys) == [redline_mod.REASON_ORDER_VIOLATION]
    # An entry after the measurement does not matter to the check.
    assert _order([lax, m, strict], lax, m, *keys, scan=[lax, m, entry_digest(strict)]) == []


def _fleet(magnitudes):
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
    return operator_kp, operator, devices, census


def _record(census, device, magnitude, name):
    return work_record(
        device[1],
        census_commitment=census.commitment_digest,
        period=PERIOD,
        workload=workload_commitment(name, secrets.token_bytes(16)),
        magnitude=magnitude,
    )


def _view(census, devices, pairs):
    accounting = PeriodAccounting(census=census, period=PERIOD)
    per_record = {}
    for index, (record, blinding, magnitude) in pairs:
        assert accounting.add_record(record, devices[index][0].public_key_jwk)
        per_record[devices[index][1].get_did()] = (magnitude, blinding)
    return accounting, build_openings(accounting, per_record)


def _attest(operator, accounting, openings, seed, size):
    derived = restraint_mod.sample_seed_for(
        seed, period=PERIOD, period_root=accounting.period_root()
    )
    return attest_restraint(
        operator,
        accounting,
        ceiling=100,
        quota=10**6,
        mode=restraint_mod.MODE_SAMPLED,
        seed_root=derived,
        sample_size=size,
        openings=openings,
    )


def _check(operator_kp, devices, census, attestation, entries, seed, scan=None):
    ledger = Ledger(entries)
    return verify_restraint(
        attestation,
        operator_kp.public_key_jwk,
        PeriodAccounting(census=census, period=PERIOD),
        policy=RestraintPolicy(min_sample_fraction=0.5),
        sample_seed=seed,
        log=ledger.trusted(ledger.head()),
        log_entries=scan if scan is not None else entries,
        device_public_keys={s.get_did(): kp.public_key_jwk for kp, s in devices},
    )


def test_restraint_refuses_a_scan_with_an_unreadable_entry():
    operator_kp, operator, devices, census = _fleet([10, 10])
    first, first_blinding = _record(census, devices[0], 10, "run-0")
    other, _ = _record(census, devices[0], 10, "run-x")
    second, second_blinding = _record(census, devices[1], 10, "run-1")
    accounting, openings = _view(
        census, devices, [(0, (first, first_blinding, 10)), (1, (second, second_blinding, 10))]
    )
    seed = restraint_mod.new_sample_seed()
    commitment = restraint_mod.seed_commitment(seed, period=PERIOD)
    reveal = restraint_mod.seed_reveal(seed, period=PERIOD)
    attestation = _attest(operator, accounting, openings, seed, 1)
    entries = [commitment, first, other, second, reveal]
    held = [commitment, first, entry_digest(other), second, reveal]
    reasons = _check(operator_kp, devices, census, attestation, entries, seed, scan=held)
    assert ordering_mod.REASON_LOG_SCAN_INCOMPLETE in reasons
    assert reasons.count(ordering_mod.REASON_LOG_SCAN_INCOMPLETE) == 1
    # Read in full, the second record for the device is seen and refused.
    full = _check(operator_kp, devices, census, attestation, entries, seed)
    assert restraint_mod.REASON_DUPLICATE_RECORD in full
    # The honest log passes.
    honest = [commitment, first, second, reveal]
    assert _check(operator_kp, devices, census, attestation, honest, seed) == []


# ---------------------------------------------------------------------------
# Seed reveal: records logged once the seed is public do not count
# ---------------------------------------------------------------------------


def test_a_record_logged_after_the_seed_reveal_is_refused():
    magnitudes = [10, 10, 10, 9000]
    operator_kp, operator, devices, census = _fleet(magnitudes)
    made = [_record(census, devices[i], m, "run-%d" % i) for i, m in enumerate(magnitudes)]
    pairs = [(i, (made[i][0], made[i][1], m)) for i, m in enumerate(magnitudes)]
    accounting, openings = _view(census, devices, pairs)
    seed = restraint_mod.new_sample_seed()
    commitment = restraint_mod.seed_commitment(seed, period=PERIOD)
    reveal = restraint_mod.seed_reveal(seed, period=PERIOD)
    assert reveal == {"type": restraint_mod.SEED_REVEAL_TYPE, "period": PERIOD, "seed": seed}
    attestation = _attest(operator, accounting, openings, seed, 2)
    records = [record for record, _ in made]
    # The light device 0 is withheld until after the seed is public.
    late = [commitment] + records[1:] + [reveal, records[0]]
    assert restraint_mod.REASON_RECORD_AFTER_REVEAL in _check(
        operator_kp, devices, census, attestation, late, seed
    )
    # Without a reveal entry the seed was never revealed through the log.
    unrevealed = [commitment] + records
    assert restraint_mod.REASON_SEED_REVEAL_MISSING in _check(
        operator_kp, devices, census, attestation, unrevealed, seed
    )
    # A reveal for another period, or of another seed, is not this reveal.
    elsewhere = [commitment] + records + [restraint_mod.seed_reveal(seed, period="2027-Q1")]
    assert restraint_mod.REASON_SEED_REVEAL_MISSING in _check(
        operator_kp, devices, census, attestation, elsewhere, seed
    )
    # A reveal logged before the commitment means the seed was public all along.
    early = [reveal, commitment] + records
    assert restraint_mod.REASON_SEED_COMMITTED_LATE in _check(
        operator_kp, devices, census, attestation, early, seed
    )
    # The honest order: commit, records, reveal, then anything.
    honest = [commitment] + records + [reveal, secrets.token_hex(8), with_proof_context(records[0])]
    reasons = _check(operator_kp, devices, census, attestation, honest, seed)
    assert restraint_mod.REASON_RECORD_AFTER_REVEAL not in reasons
    assert restraint_mod.REASON_SEED_REVEAL_MISSING not in reasons
    assert restraint_mod.REASON_SEED_MISMATCH not in reasons


def test_records_ground_after_the_reveal_never_pass():
    magnitudes = [10, 10, 10, 10, 10, 9000]
    operator_kp, operator, devices, census = _fleet(magnitudes)
    made = [_record(census, devices[i], m, "run-%d" % i) for i, m in enumerate(magnitudes)]
    heavy = made[5][0]["credentialSubject"]["workload"]
    seed = restraint_mod.new_sample_seed()
    commitment = restraint_mod.seed_commitment(seed, period=PERIOD)
    reveal = restraint_mod.seed_reveal(seed, period=PERIOD)
    policy = RestraintPolicy(min_sample_fraction=0.5)
    for _ in range(200):
        candidate = _record(census, devices[0], 10, "run-0")
        pairs = [(0, (candidate[0], candidate[1], 10))] + [
            (i, (made[i][0], made[i][1], magnitudes[i])) for i in range(1, 6)
        ]
        accounting, openings = _view(census, devices, pairs)
        derived = restraint_mod.sample_seed_for(
            seed, period=PERIOD, period_root=accounting.period_root()
        )
        size = restraint_mod.required_sample_size(policy, 6)
        if heavy not in sample_workloads(derived, list(accounting.workload_aggregates()), size):
            break
    attestation = _attest(operator, accounting, openings, seed, size)
    entries = [commitment] + [made[i][0] for i in range(1, 6)] + [reveal, candidate[0]]
    reasons = _check(operator_kp, devices, census, attestation, entries, seed)
    assert reasons != [] and restraint_mod.REASON_RECORD_AFTER_REVEAL in reasons


# ---------------------------------------------------------------------------
# Seed format
# ---------------------------------------------------------------------------


def _b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


@pytest.mark.parametrize(
    "seed",
    [
        "0" * 32,
        "0" * 42,
        _b64(b"\x00" * 31),
        _b64(b"\x01" * 32) + "=",
        _b64(b"\x01" * 32)[:-1] + "B",
        "+" * 43,
        " " + _b64(b"\x01" * 32),
        42,
    ],
)
def test_a_seed_that_is_not_32_bytes_of_base64url_is_refused(seed):
    with pytest.raises(common_mod.PacingError):
        restraint_mod.seed_commitment(seed, period=PERIOD)
    with pytest.raises(common_mod.PacingError):
        restraint_mod.seed_reveal(seed, period=PERIOD)


def test_a_seed_of_32_bytes_or_more_is_accepted():
    for seed in (restraint_mod.new_sample_seed(), _b64(secrets.token_bytes(48))):
        assert restraint_mod.seed_commitment(seed, period=PERIOD)["seedDigest"].startswith("u")
    assert len(restraint_mod.new_sample_seed()) == 43


# ---------------------------------------------------------------------------
# One unreadable entry never breaks every later scan
# ---------------------------------------------------------------------------


def _deep(depth):
    value = {}
    current = value
    for _ in range(depth):
        current["a"] = {}
        current = current["a"]
    return value


def test_a_deeply_nested_log_entry_is_passed_over():
    operator_kp, _, evaluator_kp, lax, _, m = _policies()
    deep = _deep(MAX_NESTING + 2)
    assert ordering_mod.as_record(deep) is None
    assert ordering_mod.position_key(deep) is None
    for entries in ([lax, m, deep], [lax, deep, m], [deep, lax, m]):
        assert _order(entries, lax, m, operator_kp, evaluator_kp) == []


def test_a_scan_error_names_the_entry():
    ledger = Ledger(["a", "b"])
    with pytest.raises(ordering_mod.LogScanError) as caught:
        ordering_mod.LogScan(ledger.trusted(ledger.head()), ["a", 7])
    assert caught.value.reason == ordering_mod.REASON_LOG_SCAN_MISMATCH
    assert caught.value.index == 1 and "entry 1" in str(caught.value)


# ---------------------------------------------------------------------------
# Budget payee names
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "name",
    [
        "acme .com",
        "acme .com",
        "acme\xa0.com",
        "ac me.com",
        "acme.com\U0001d17b",
        "acme̸.com",
        "xn--acme-.com",
        "xn--zz.com",
        "acme..com",
        "acme\u0301",
        "acme\u0301.com",
        "\u0301acme",
        "9\u0301.com",
        "\u092d\u093e\u093e\u093e\u093e\u0930\u0924",
    ],
)
def test_payee_names_with_space_marks_or_bad_labels_are_refused(name):
    assert bud._norm_cp(name) is None


def test_unicode_and_ace_spellings_of_a_domain_share_one_cap():
    assert bud._norm_cp("bücher.example") == "xn--bcher-kva.example"
    assert bud._norm_cp("XN--BCHER-KVA.EXAMPLE") == "xn--bcher-kva.example"
    assert bud._norm_cp("Acme.COM.") == "acme.com"
    # A did:web DID shares its host's cap (round 6: one payee, one cap);
    # other names that are not domain-like are not converted.
    assert bud._norm_cp("did:web:agent.example.com") == "agent.example.com"
    assert bud._norm_cp("acme") == "acme"
    keypair = generate_identity(domain="principal.example.com")
    principal = Signer(private_key=keypair.private_key_jwk, did=keypair.did)
    agent = "did:web:agent.example.com"
    credential = bud.build_budget_credential(
        principal,
        subject_did=agent,
        currency="USD",
        daily=10**6,
        per_counterparty={"bücher.example": 50},
    )
    verifier = bud.BudgetVerifier(credential, public_key=keypair.public_key_jwk, agent_did=agent)
    assert verifier.check_and_record(
        40, counterparty="xn--bcher-kva.example", currency="USD"
    ).allowed
    over = verifier.check_payment(20, counterparty="bücher.example", currency="USD")
    assert not over.allowed and any(r.startswith("over_counterparty") for r in over.reasons)


# ---------------------------------------------------------------------------
# Reputation: an upheld dispute that arrives before its receipt
# ---------------------------------------------------------------------------


def test_an_upheld_dispute_is_remembered_until_its_receipt_arrives():
    rp_kp, rp = identity("rp.example.com")
    _, challenger = identity("challenger.example.org")
    arbiter_kp, arbiter = identity("arbiter.example.org")
    agent = "did:web:agent.example.com"

    def resolver(did):
        return rp_kp.public_key_jwk if did == rp.get_did() else None

    bad = build_state_receipt(rp, agent=agent, interaction_id="fake", action="x", result="success")
    good = build_state_receipt(rp, agent=agent, interaction_id="ok", action="x", result="success")
    resolution = build_dispute_resolution(
        arbiter, dispute=build_dispute(challenger, receipt=bad, reason="fabricated"), upheld=True
    )
    ledger = ReputationLedger(resolver=resolver)
    ledger.append(good)
    assert ledger.apply_resolution(resolution, arbiter_kp.public_key_jwk) is False
    ledger.append(bad)
    assert ledger.count(agent) == 1
    assert ledger.receipts(agent) == [good]
    # A resolution naming the older whole-bytes digest is remembered the same way.
    older = copy.deepcopy(resolution)
    older["credentialSubject"]["receipt"]["digest"] = _whole_digest(bad)
    older.pop("proof")
    older["proof"] = data_integrity.build_proof(
        older, common_mod.raw_priv(arbiter), arbiter.verification_method_id()
    )
    second = ReputationLedger(resolver=resolver)
    assert second.apply_resolution(older, arbiter_kp.public_key_jwk) is False
    second.append(bad)
    second.append(good)
    assert second.receipts(agent) == [good]
    # Applied after the receipt, it reports a match.
    third = ReputationLedger(resolver=resolver)
    third.append(bad)
    assert third.apply_resolution(resolution, arbiter_kp.public_key_jwk) is True
    assert third.count(agent) == 0


def test_payee_names_in_scripts_that_write_vowels_with_marks_get_their_own_caps():
    devanagari = "\u0930\u093e\u092e\u091f\u094d\u0930\u0947\u0921\u0930\u094d\u0938"
    thai = "\u0e23\u0e49\u0e32\u0e19\u0e04\u0e49\u0e32"
    assert bud._norm_cp(devanagari) == devanagari
    assert bud._norm_cp(thai) == thai
    assert bud._norm_cp("\u092d\u093e\u0930\u0924.example") == "xn--h2brj9c.example"
    assert bud._norm_cp("caf\xe9.example") is not None
    keypair = generate_identity(domain="principal.example.com")
    principal = Signer(private_key=keypair.private_key_jwk, did=keypair.did)
    agent = "did:web:agent.example.com"
    credential = bud.build_budget_credential(
        principal,
        subject_did=agent,
        currency="USD",
        daily=10**6,
        per_counterparty={devanagari: 50, thai: 30},
    )
    verifier = bud.BudgetVerifier(credential, public_key=keypair.public_key_jwk, agent_did=agent)
    assert verifier.check_and_record(40, counterparty=devanagari, currency="USD").allowed
    assert verifier.check_and_record(30, counterparty=thai, currency="USD").allowed
    assert not verifier.check_payment(20, counterparty=devanagari, currency="USD").allowed
    assert not verifier.check_payment(1, counterparty=thai, currency="USD").allowed
