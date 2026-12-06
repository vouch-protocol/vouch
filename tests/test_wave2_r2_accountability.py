"""Adversarial tests: Pacing Profile ordering and restraint, budgets, audit trail, nesting.

Each test reproduces an attack against the earlier code and checks that it is
now refused (fail closed), plus the honest path that must keep working.
"""

import base64
import hashlib
import json
import os
import secrets
from datetime import datetime, timedelta, timezone

import pytest

from vouch import Signer, generate_identity
from vouch.accountability import outcomes as acct
from vouch.accountability import audit_trail as at
from vouch.profiles import budgets as bud
from vouch.crypto.jcs import canonicalize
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
    enroll_device,
    log_evidence,
    measurement_record,
    open_round,
    publish_policy,
    reveal_measurement,
    sample_workloads,
    verify_restraint,
    work_record,
    workload_commitment,
)
from vouch.profiles.pacing import _common as common_mod
from vouch.profiles.pacing import _pedersen as pedersen
from vouch.profiles.pacing import disclosure as disclosure_mod
from vouch.profiles.pacing import ordering as ordering_mod
from vouch.profiles.pacing import redline as redline_mod
from vouch.profiles.pacing import restraint as restraint_mod
from vouch.profiles.pacing._common import base_credential, blinded_commitment
from vouch.accountability.transparency import TransparencyLog, sign_tree_head

PERIOD = "2026-Q3"


def identity(domain):
    keypair = generate_identity(domain=domain)
    return keypair, Signer(private_key=keypair.private_key_jwk, did=keypair.did)


def leaf_key(record):
    """The record's signed form (canonical JSON with its proof, a proof
    @context equal to the document's left out) in multibase: how evidence is
    filed."""
    from vouch.profiles.pacing import ordering

    digest = hashlib.sha256(canonicalize(ordering.signed_form(record))).digest()
    return "u" + base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def deep(depth=5000):
    value = []
    for _ in range(depth):
        value = [value]
    return value


class Ledger:
    def __init__(self, log_id=None):
        self.keypair, self.signer = identity("log.example.org")
        self.log = TransparencyLog()
        self.log_id = log_id or self.signer.get_did()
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


# ---------------------------------------------------------------------------
# N1, N10, N11: restraint terms come from the verifier
# ---------------------------------------------------------------------------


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
    accounting = PeriodAccounting(census=census, period=PERIOD)
    per_record = {}
    handles = [workload_commitment("run-%d" % i, b"s" * 16) for i in range(len(magnitudes))]
    for i, ((kp, s), m) in enumerate(zip(devices, magnitudes)):
        record, blinding = work_record(
            s,
            census_commitment=census.commitment_digest,
            period=PERIOD,
            workload=handles[i],
            magnitude=m,
        )
        assert accounting.add_record(record, kp.public_key_jwk)
        per_record[s.get_did()] = (m, blinding)
        DEVICE_KEYS[s.get_did()] = kp.public_key_jwk
    return operator_kp, operator, accounting, build_openings(accounting, per_record), handles


DEVICE_KEYS = {}


def test_seed(label):
    """A seed in the new_sample_seed format, fixed by a label so a test can repeat it."""
    raw = hashlib.sha256(label.encode("utf-8")).digest()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


test_seed.__test__ = False


def bound_seed(accounting, verifier_seed):
    """Commit the seed, log the period's records, fix the head, derive the sample seed."""
    ledger = Ledger()
    ledger.append(restraint_mod.seed_commitment(verifier_seed, period=accounting.period))
    for entry in list(accounting.records.values()) + list(accounting.absences.values()):
        ledger.append(entry)
    ledger.append(restraint_mod.seed_reveal(verifier_seed, period=accounting.period))
    head = ledger.head()
    seed = restraint_mod.sample_seed_for(
        verifier_seed,
        period=accounting.period,
        period_root=accounting.period_root(),
    )
    bound = dict(
        log=ledger.trusted(head), log_entries=ledger.entries, device_public_keys=DEVICE_KEYS
    )
    return bound, seed


def test_n1_operator_ground_seed_is_refused_and_verifier_seed_rules():
    operator_kp, operator, accounting, openings, handles = _fleet([10, 10, 10, 10, 10, 9000])
    heavy = handles[5]
    workloads = list(accounting.workload_aggregates())
    half = dict(min_sample_size=3, min_sample_fraction=0.5)
    ground = next(
        "uroot-%d" % n
        for n in range(10000)
        if heavy not in sample_workloads("uroot-%d" % n, workloads, 3)
    )
    attestation = attest_restraint(
        operator,
        accounting,
        ceiling=100,
        quota=100000,
        mode=restraint_mod.MODE_SAMPLED,
        seed_root=ground,
        sample_size=3,
        openings=openings,
    )
    key = operator_kp.public_key_jwk
    # No verifier seed: sampled mode is refused.
    reasons = verify_restraint(attestation, key, accounting, policy=RestraintPolicy(**half))
    assert "sample_seed_not_supplied" in reasons
    # A verifier seed the operator did not use: refused.
    verifier_seed = bound = derived = None
    for n in range(10000):
        verifier_seed = test_seed("verifier-seed-for-this-period-only-%d" % n)
        bound, derived = bound_seed(accounting, verifier_seed)
        if heavy in sample_workloads(derived, workloads, 3):
            break
    mismatched = verify_restraint(
        attestation,
        key,
        accounting,
        policy=RestraintPolicy(**half),
        sample_seed=verifier_seed,
        **bound,
    )
    assert "sample_seed_mismatch" in mismatched
    assert mismatched.seed_basis == restraint_mod.SEED_VERIFIER
    # A seed fixed in the policy is refused when it is the only seed.
    assert "sample_seed_static" in verify_restraint(
        attestation,
        key,
        accounting,
        policy=RestraintPolicy(sample_seed=verifier_seed, **half),
        **bound,
    )
    # The operator draws from the verifier's bound seed: the heavy workload is opened and caught.
    honest = attest_restraint(
        operator,
        accounting,
        ceiling=100,
        quota=100000,
        mode=restraint_mod.MODE_SAMPLED,
        seed_root=derived,
        sample_size=3,
        openings=openings,
    )
    caught = verify_restraint(
        honest, key, accounting, policy=RestraintPolicy(**half), sample_seed=verifier_seed, **bound
    )
    assert restraint_mod.REASON_CEILING_EXCEEDED in caught
    assert "sample_seed_mismatch" not in caught
    # Explicit opt-in to an operator-chosen seed is accepted and labelled.
    opted = verify_restraint(
        attestation,
        key,
        accounting,
        policy=RestraintPolicy(allow_operator_seed=True, min_sample_fraction=0.5),
    )
    assert opted == []
    assert opted.seed_basis == restraint_mod.SEED_OPERATOR


def test_n10_policy_caps_the_declared_ceiling_and_quota():
    operator_kp, operator, accounting, openings, _ = _fleet([10, 10, 9000])
    lax = attest_restraint(operator, accounting, ceiling=10**12, quota=10**12, openings=openings)
    policy = RestraintPolicy(max_ceiling=100, max_quota=1000)
    reasons = verify_restraint(lax, operator_kp.public_key_jwk, accounting, policy=policy)
    assert "ceiling_above_policy" in reasons
    assert "quota_above_policy" in reasons
    fair = attest_restraint(operator, accounting, ceiling=100, quota=10000, openings=openings)
    reasons = verify_restraint(
        fair, operator_kp.public_key_jwk, accounting, policy=RestraintPolicy(max_ceiling=100)
    )
    assert reasons == [restraint_mod.REASON_CEILING_EXCEEDED]
    with pytest.raises(common_mod.PacingError):
        RestraintPolicy(max_ceiling=-1)


def test_n11_external_proof_backend_must_be_allowed_by_the_verifier():
    operator_kp, operator, accounting, openings, handles = _fleet([10, 10])
    total = (
        sum(m for m, _ in openings.values()),
        pedersen.aggregate_blindings(b for _, b in openings.values()),
    )
    attestation = attest_restraint(
        operator,
        accounting,
        ceiling=50,
        quota=100,
        mode=restraint_mod.MODE_EXTERNAL_PROOF,
        external_proof={"backend": "lenient"},
        total_opening=total,
    )
    restraint_mod.register_proof_backend("lenient", lambda proof, params: True)
    try:
        key = operator_kp.public_key_jwk
        assert "proof_backend_not_allowed" in verify_restraint(attestation, key, accounting)
        audited_only = RestraintPolicy(allowed_backends=frozenset({"audited"}))
        assert "proof_backend_not_allowed" in verify_restraint(
            attestation, key, accounting, policy=audited_only
        )
        trusting = RestraintPolicy(allowed_backends=frozenset({"lenient"}))
        assert verify_restraint(attestation, key, accounting, policy=trusting) == []
    finally:
        restraint_mod.clear_proof_backends()


# ---------------------------------------------------------------------------
# N2, N3, N8: disclosure rounds
# ---------------------------------------------------------------------------


def _round(predicate=disclosure_mod.PREDICATE_MAXIMUM, round_id="r-1"):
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
        predicate=predicate,
    )
    keys = {a.get_did(): a_kp.public_key_jwk, b.get_did(): b_kp.public_key_jwk}
    return convenor_kp, descriptor, a, b, keys


def _evidence(ledger, head, placed):
    """Evidence filed both by log entry and by credential id (the id key is ignored now)."""
    evidence = {}
    for index, record in placed:
        item = log_evidence(ledger.log, index, head)
        evidence[record["id"]] = item
        evidence[leaf_key(record)] = item
    return evidence


def test_n2_copied_commitment_cannot_be_replayed():
    convenor_kp, descriptor, a, b, keys = _round()
    ledger = Ledger()
    ca = commit_measurement(a, descriptor=descriptor, value=10.0, blinding=b"A" * 16)
    ledger.append(ca)
    cb = base_credential(
        b,
        disclosure_mod.COMMITMENT_TYPE,
        {
            "id": "r-1#" + b.get_did(),
            "round": "r-1",
            "descriptor": disclosure_mod.descriptor_digest(descriptor),
            "participant": b.get_did(),
            "commitment": ca["credentialSubject"]["commitment"],
        },
    )
    ledger.append(cb)
    ledger.filler(6)
    ra = reveal_measurement(a, descriptor=descriptor, value=10.0, blinding=b"A" * 16)
    ledger.append(ra)
    rb = reveal_measurement(b, descriptor=descriptor, value=10.0, blinding=b"A" * 16)
    ledger.append(rb)
    head = ledger.head()
    state = collect_round(
        descriptor,
        commitments=[ca, cb],
        reveals=[rb, ra],
        participant_public_keys=keys,
        convenor_public_key=convenor_kp.public_key_jwk,
        log=ledger.trusted(head),
        evidence=_evidence(ledger, head, ((0, ca), (1, cb), (6, ra), (7, rb))),
    )
    assert b.get_did() not in state.revealed
    assert state.revealed == {a.get_did(): 10.0}
    # B's copy opens only for A, so B holds no commitment at all.
    assert state.states[b.get_did()] == "not-committed"
    assert "copied_commitment" in state.reasons
    assert disclosure_mod.evaluate_predicate(descriptor, state)["result"] == a.get_did()
    # The commitment itself binds the participant and the descriptor.
    digest = disclosure_mod.descriptor_digest(descriptor)
    for_a = disclosure_mod.commitment_payload("r-1", a.get_did(), digest, 10.0)
    for_b = disclosure_mod.commitment_payload("r-1", b.get_did(), digest, 10.0)
    other = disclosure_mod.commitment_payload("r-1", a.get_did(), "uOTHER", 10.0)
    assert len({blinded_commitment(p, b"A" * 16) for p in (for_a, for_b, other)}) == 3


def test_n3_evidence_is_keyed_by_log_entry_not_credential_id():
    convenor_kp, descriptor, a, b, keys = _round(round_id="r-2")
    ledger = Ledger()
    ca = commit_measurement(a, descriptor=descriptor, value=50.0, blinding=b"A" * 16)
    ledger.append(ca)
    cb = commit_measurement(b, descriptor=descriptor, value=1.0, blinding=b"B" * 16)
    ledger.append(cb)
    junk = base_credential(b, "SomethingElse", {"id": "x"}, credential_id=ca["id"])
    ledger.append(junk)
    ledger.filler(6)
    ra = reveal_measurement(a, descriptor=descriptor, value=50.0, blinding=b"A" * 16)
    ledger.append(ra)
    rb = reveal_measurement(b, descriptor=descriptor, value=1.0, blinding=b"B" * 16)
    ledger.append(rb)
    head = ledger.head()
    evidence = {}
    for index, record in ((0, ca), (1, cb), (2, junk), (6, ra), (7, rb)):
        evidence[leaf_key(record)] = log_evidence(ledger.log, index, head)
    state = collect_round(
        descriptor,
        commitments=[ca, cb],
        reveals=[ra, rb],
        participant_public_keys=keys,
        convenor_public_key=convenor_kp.public_key_jwk,
        log=ledger.trusted(head),
        evidence=evidence,
    )
    assert state.states[a.get_did()] == disclosure_mod.STATE_REVEALED
    assert disclosure_mod.evaluate_predicate(descriptor, state)["result"] == a.get_did()
    # A map keyed by the signer-chosen id is never consulted.
    by_id = {ca["id"]: log_evidence(ledger.log, 0, head)}
    assert ordering_mod.evidence_for(by_id, ca) is None
    assert ordering_mod.evidence_for({leaf_key(ca): by_id[ca["id"]]}, ca) is by_id[ca["id"]]


def test_n8_two_in_round_commitments_disqualify_the_participant():
    convenor_kp, descriptor, a, b, keys = _round(round_id="r-3")
    ledger = Ledger()
    ca = commit_measurement(a, descriptor=descriptor, value=50.0, blinding=b"A" * 16)
    ledger.append(ca)
    cb1 = commit_measurement(b, descriptor=descriptor, value=1.0, blinding=b"B" * 16)
    ledger.append(cb1)
    cb2 = commit_measurement(b, descriptor=descriptor, value=99.0, blinding=b"C" * 16)
    ledger.append(cb2)
    ledger.filler(6)
    ra = reveal_measurement(a, descriptor=descriptor, value=50.0, blinding=b"A" * 16)
    ledger.append(ra)
    rb = reveal_measurement(b, descriptor=descriptor, value=99.0, blinding=b"C" * 16)
    ledger.append(rb)
    head = ledger.head()
    evidence = _evidence(ledger, head, ((0, ca), (1, cb1), (2, cb2), (6, ra), (7, rb)))
    for order in ([cb2, ca, cb1], [cb1, ca, cb2]):
        state = collect_round(
            descriptor,
            commitments=order,
            reveals=[ra, rb],
            participant_public_keys=keys,
            convenor_public_key=convenor_kp.public_key_jwk,
            log=ledger.trusted(head),
            evidence=evidence,
        )
        assert disclosure_mod.REASON_DUPLICATE_COMMITMENT in state.reasons
        assert state.states[b.get_did()] == "disqualified"
        assert b.get_did() not in state.revealed
        assert disclosure_mod.evaluate_predicate(descriptor, state)["result"] == a.get_did()
    # The same credential presented twice is one commitment, not two.
    state = collect_round(
        descriptor,
        commitments=[ca, ca],
        reveals=[ra],
        participant_public_keys=keys,
        convenor_public_key=convenor_kp.public_key_jwk,
        log=ledger.trusted(head),
        evidence=evidence,
    )
    assert state.states[a.get_did()] == disclosure_mod.STATE_REVEALED
    assert disclosure_mod.REASON_DUPLICATE_COMMITMENT not in state.reasons


# ---------------------------------------------------------------------------
# N4, N9: red line ordering
# ---------------------------------------------------------------------------


def test_n4_a_superseded_policy_cannot_be_shown_for_a_later_measurement():
    okp, op = identity("operator.example.com")
    ekp, ev = identity("evaluator.example.org")
    lax = publish_policy(
        op, commit_policy([Threshold("cyber", "cyber-uplift", ">=", 0.90, "halt")])
    )
    strict = publish_policy(
        op, commit_policy([Threshold("cyber", "cyber-uplift", ">=", 0.40, "halt")])
    )
    _, rival = identity("rival.example.com")
    noise = publish_policy(rival, commit_policy([Threshold("x", "y", ">=", 0.1, "halt")]))
    ledger = Ledger()
    ledger.append(lax)
    ledger.append(noise)
    ledger.append(strict)
    m = measurement_record(
        ev, measurement="cyber-uplift", value=0.52, subject_of_measurement="model-x"
    )
    ledger.append(m)
    head = ledger.head()
    common = dict(log=ledger.trusted(head), log_entries=ledger.entries)
    # Without the verifier's own scan the check refuses.
    assert check_ordering(
        lax, m, okp.public_key_jwk, ekp.public_key_jwk, log=ledger.trusted(head)
    ) == [ordering_mod.REASON_LOG_SCAN_MISSING]
    shown_lax = check_ordering(lax, m, okp.public_key_jwk, ekp.public_key_jwk, **common)
    assert shown_lax == [redline_mod.REASON_SUPERSEDED]
    # Policies signed by someone else are not the operator's, and are skipped.
    shown_strict = check_ordering(strict, m, okp.public_key_jwk, ekp.public_key_jwk, **common)
    assert shown_strict == []
    # A scan with an entry left out does not hash to the head.
    trimmed = [entry for entry in ledger.entries if entry is not strict]
    assert check_ordering(
        lax,
        m,
        okp.public_key_jwk,
        ekp.public_key_jwk,
        log=ledger.trusted(head),
        log_entries=trimmed,
    ) == [ordering_mod.REASON_LOG_SCAN_MISMATCH]


def test_n9_log_id_is_required_and_forked_heads_are_refused():
    okp, op = identity("operator.example.com")
    ekp, ev = identity("evaluator.example.org")
    with pytest.raises(TypeError):
        TrustedLog(okp.public_key_jwk)
    with pytest.raises(common_mod.PacingError):
        TrustedLog(okp.public_key_jwk, log_id="")
    # One key, one logId, two histories: the measurement is in one, the policy in the other.
    main = Ledger(log_id="log-1")
    main.filler(50)
    m = measurement_record(
        ev, measurement="cyber-uplift", value=0.52, subject_of_measurement="model-y"
    )
    main.append(m)
    head_main = main.head()
    fork_log = TransparencyLog()
    late = publish_policy(
        op, commit_policy([Threshold("cyber", "cyber-uplift", ">=", 0.9, "halt")])
    )
    fork_log.append(late)
    head_fork = sign_tree_head(main.signer, fork_log, log_id="log-1")
    policy_evidence = log_evidence(fork_log, 0, head_fork)
    assert ordering_mod.prove_position(late, policy_evidence, main.trusted(head_main)) is None
    # The verifier's scan of its own history does not hold the policy.
    result = check_ordering(
        late,
        m,
        okp.public_key_jwk,
        ekp.public_key_jwk,
        log=main.trusted(head_main),
        log_entries=main.entries,
    )
    assert result == [ordering_mod.REASON_LOG_EVIDENCE_INVALID]
    # The fork's entries do not hash to the verifier's head.
    assert check_ordering(
        late,
        m,
        okp.public_key_jwk,
        ekp.public_key_jwk,
        log=main.trusted(head_main),
        log_entries=[late],
    ) == [ordering_mod.REASON_LOG_SCAN_MISMATCH]
    # A second log under the same key with another logId is refused as well.
    shard = Ledger(log_id="shard-b")
    shard.signer, shard.keypair = main.signer, main.keypair
    shard.append(late)
    shard_head = shard.head()
    shard_evidence = log_evidence(shard.log, 0, shard_head)
    assert ordering_mod.prove_position(late, shard_evidence, main.trusted(head_main)) is None
    # An older head of the same history is accepted with a consistency proof, and refused without.
    honest = Ledger(log_id="log-2")
    policy = publish_policy(
        op, commit_policy([Threshold("cyber", "cyber-uplift", ">=", 0.4, "halt")])
    )
    honest.append(policy)
    old_head = honest.head()
    honest.filler(10)
    honest.append(m)
    new_head = honest.head()
    with_proof = log_evidence(honest.log, 0, old_head, trusted_head=new_head)
    assert "consistencyProof" in with_proof
    trusted = honest.trusted(new_head)
    assert ordering_mod.prove_position(policy, with_proof, trusted).index == 0
    without = log_evidence(honest.log, 0, old_head)
    assert ordering_mod.prove_position(policy, without, trusted) is None
    assert (
        check_ordering(
            policy,
            m,
            okp.public_key_jwk,
            ekp.public_key_jwk,
            log=trusted,
            log_entries=honest.entries,
        )
        == []
    )


# ---------------------------------------------------------------------------
# N5, N6, N12, N14: budgets
# ---------------------------------------------------------------------------


@pytest.fixture
def parties():
    pkp, principal = identity("principal.example.com")
    _, a = identity("agent-a.example.com")
    _, b = identity("agent-b.example.com")
    return pkp, principal, a.get_did(), b.get_did()


def test_n5_mandate_payer_is_never_trusted_on_its_own(parties):
    pkp, principal, a, b = parties
    budget_a = bud.build_budget_credential(
        principal, subject_did=a, currency="USD", per_transaction=100
    )
    mandate = {"amount": "90", "currency": "USD", "payer": a}
    with pytest.raises(TypeError):
        bud.verify_mandate_within_budget(budget_a, mandate, budget_public_key=pkp.public_key_jwk)
    as_b = bud.verify_mandate_within_budget(
        budget_a, mandate, budget_public_key=pkp.public_key_jwk, agent_did=b
    )
    assert not as_b.allowed
    spoofed = bud.verify_mandate_within_budget(
        budget_a,
        {"amount": "90", "currency": "USD", "payer": b},
        budget_public_key=pkp.public_key_jwk,
        agent_did=a,
    )
    assert not spoofed.allowed and "mandate_payer_mismatch" in spoofed.reasons
    honest = bud.verify_mandate_within_budget(
        budget_a, mandate, budget_public_key=pkp.public_key_jwk, agent_did=a
    )
    assert honest.allowed, honest.reasons


def test_n6_non_string_and_lookalike_payees_hit_the_cap(parties):
    pkp, principal, a, _ = parties
    capped = bud.build_budget_credential(
        principal,
        subject_did=a,
        currency="USD",
        per_transaction=1000,
        per_counterparty={"acme": 50, "12345": 50},
    )

    def check(payee):
        return bud.verify_mandate_within_budget(
            capped,
            {"amount": 900, "currency": "USD", "payee": payee},
            budget_public_key=pkp.public_key_jwk,
            agent_did=a,
        )

    for payee in (12345, ["acme"], {"name": "acme"}, {"id": 12345}, 1.5, True):
        verdict = check(payee)
        assert not verdict.allowed and verdict.reasons == ["counterparty_invalid"], payee
    for payee in ({"id": "acme"}, "ａｃｍｅ", " ACME ", "ACMÉ"[:4]):
        verdict = check(payee)
        assert not verdict.allowed and any(
            r.startswith("over_counterparty:acme") for r in verdict.reasons
        ), payee
    conflicting = bud.verify_mandate_within_budget(
        capped,
        {"amount": 10, "currency": "USD", "payee": "acme", "counterparty": "other"},
        budget_public_key=pkp.public_key_jwk,
        agent_did=a,
    )
    assert not conflicting.allowed and conflicting.reasons == ["counterparty_ambiguous"]
    v = bud.BudgetVerifier(capped, public_key=pkp.public_key_jwk, agent_did=a)
    assert v.check_and_record(40, currency="USD", counterparty="ａｃｍｅ").allowed
    assert not v.check_payment(20, currency="USD", counterparty="Acme").allowed


def test_n12_scope_is_enforced(parties):
    pkp, principal, a, _ = parties
    subs = bud.build_budget_credential(
        principal, subject_did=a, currency="USD", per_transaction=100, scope=["subscriptions"]
    )
    v = bud.BudgetVerifier(subs, public_key=pkp.public_key_jwk, agent_did=a)
    refused = v.check_and_record(50, currency="USD")
    assert not refused.allowed and "scope_not_granted:payments" in refused.reasons
    assert not v.check_payment(50, currency="USD", scope="wire-transfer").allowed
    assert v.check_and_record(50, currency="USD", scope="subscriptions").allowed
    mandate = bud.verify_mandate_within_budget(
        subs, {"amount": 5, "currency": "USD"}, budget_public_key=pkp.public_key_jwk, agent_did=a
    )
    assert not mandate.allowed and "scope_not_granted:payments" in mandate.reasons
    assert bud.verify_mandate_within_budget(
        subs,
        {"amount": 5, "currency": "USD"},
        budget_public_key=pkp.public_key_jwk,
        agent_did=a,
        scope="subscriptions",
    ).allowed
    default = bud.build_budget_credential(
        principal, subject_did=a, currency="USD", per_transaction=100
    )
    assert (
        bud.BudgetVerifier(default, public_key=pkp.public_key_jwk, agent_did=a)
        .check_payment(5, currency="USD")
        .allowed
    )


def test_n14_check_and_record_uses_one_instant(parties, monkeypatch):
    pkp, principal, a, _ = parties
    credential = bud.build_budget_credential(
        principal, subject_did=a, currency="USD", daily=100, valid_seconds=3 * 86400
    )
    v = bud.BudgetVerifier(credential, public_key=pkp.public_key_jwk, agent_did=a)
    today = datetime.now(timezone.utc).date()
    day_end = datetime(today.year, today.month, today.day, 23, 59, 59, 999999, tzinfo=timezone.utc)
    instants = iter([day_end, day_end + timedelta(microseconds=1)])
    real = bud.timefmt.resolve_now

    def ticking(now=None, name="now"):
        return next(instants) if now is None else real(now, name)

    monkeypatch.setattr(bud.timefmt, "resolve_now", ticking)
    assert v.check_and_record(10, currency="USD").allowed
    monkeypatch.setattr(bud.timefmt, "resolve_now", real)
    # The payment was checked on day one, so it must count against day one.
    assert not v.check_payment(95, currency="USD", now=day_end).allowed
    assert v.check_payment(90, currency="USD", now=day_end).allowed


# ---------------------------------------------------------------------------
# N7: audit trail resync
# ---------------------------------------------------------------------------


def _writer(tmp_path, n=5):
    path = os.path.join(str(tmp_path), "trail.jsonl")
    trail = at.AuditTrail(path)
    for i in range(n):
        trail.append(
            "act-%d" % i, actor="did:web:agent.example.com", timestamp="2026-06-14T00:00:0%dZ" % i
        )
    return path, trail


def test_n7_truncated_file_is_refused_not_adopted(tmp_path):
    path, trail = _writer(tmp_path)
    lines = open(path).read().splitlines(True)
    with open(path, "w") as fh:
        fh.writelines(lines[:2])
    with pytest.raises(ValueError, match="truncated"):
        trail.append("act-5")
    assert len(trail) == 5
    assert len(at.load_trail(path)) == 2  # nothing was written on top of the cut file
    # An emptied file is truncation too.
    open(path, "w").close()
    with pytest.raises(ValueError, match="truncated"):
        trail.append("act-5")


def test_n7_same_size_rewrite_and_fork_are_refused(tmp_path):
    path, trail = _writer(tmp_path, n=3)
    size = os.path.getsize(path)
    forged = at.AuditTrail()
    for i in range(3):
        forged.append(
            "act-%d" % (i if i != 1 else 7),
            actor="did:web:agent.example.com",
            timestamp="2026-06-14T00:00:0%dZ" % i,
        )
    with open(path, "w") as fh:
        for entry in forged.entries:
            fh.write(json.dumps(entry.to_dict()) + "\n")
    assert os.path.getsize(path) == size
    with pytest.raises(ValueError, match="rewritten"):
        trail.append("act-3")
    # A longer, self-verifying file that forks off our chain is refused too.
    for i in range(3, 6):
        forged.append("act-%d" % i, timestamp="2026-06-14T00:00:0%dZ" % i)
    with open(path, "w") as fh:
        for entry in forged.entries:
            fh.write(json.dumps(entry.to_dict()) + "\n")
    with pytest.raises(ValueError, match="rewritten"):
        trail.append("act-3")
    assert at.load_trail(path).head == forged.head


def test_n7_another_writer_extension_is_still_adopted(tmp_path):
    path, first = _writer(tmp_path, n=2)
    second = at.AuditTrail(path)
    second.append("from-second")
    first.append("from-first")
    second.append("from-second-again")
    disk = at.load_trail(path)
    assert len(disk) == 5 and disk.verify() == (True, None)
    assert [e.action for e in disk.entries][2:] == [
        "from-second",
        "from-first",
        "from-second-again",
    ]
    assert first.opened_head == (0, at.GENESIS_HASH)
    assert second.opened_head == (2, disk.entries[1].entry_hash)


# ---------------------------------------------------------------------------
# N13: deep nesting refuses instead of raising
# ---------------------------------------------------------------------------


def test_n13_deep_nesting_is_refused_without_raising():
    kp, signer = identity("x.example.com")
    settlement = {"method": "m", "resolutionCriteria": "c"}
    commitment, secret = acct.commit_outcome(signer, claim={"w": 1}, settlement=settlement)
    attestation = acct.attest_outcome(
        signer, commitment=commitment, outcome={"r": 1}, secret=secret
    )
    attestation["credentialSubject"]["outcome"]["x"] = deep()
    ok, subject, reasons = acct.verify_attestation_reasons(attestation, kp.public_key_jwk)
    assert ok is False and subject is None and reasons
    clean = acct.attest_outcome(signer, commitment=commitment, outcome={"r": 1}, secret=secret)
    deep_commitment = dict(commitment)
    deep_commitment["x"] = deep()
    ok, _, reasons = acct.verify_attestation_reasons(
        clean, kp.public_key_jwk, commitment=deep_commitment, committer_public_key=kp.public_key_jwk
    )
    assert ok is False and reasons
    ok, _, reasons = acct.verify_commitment_reasons(deep_commitment, kp.public_key_jwk)
    assert ok is False and reasons
    pacing = base_credential(signer, "T", {"id": "x"})
    pacing["credentialSubject"]["x"] = deep()
    assert common_mod.verify_credential(pacing, kp.public_key_jwk, "T") is False
    ledger = Ledger()
    record = base_credential(signer, "T", {"id": "y"})
    ledger.append(record)
    head = ledger.head()
    evidence = log_evidence(ledger.log, 0, head)
    evidence["treeHead"] = dict(head, x=deep())
    assert ordering_mod.prove_position(record, evidence, ledger.trusted()) is None
