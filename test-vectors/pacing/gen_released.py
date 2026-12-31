#!/usr/bin/env python3
"""
Write ``released_5_0_0.json``: pacing records made by the published 5.0.0.

Each case is one request to a rule that checks signed records, with records
that the 5.0.0 functions signed, and what 5.0.0 answers. Every later version
gives the same answers with no options set, in every language.

The file is written once and kept. It is made with the published package, with
this checkout left off the path:

    pip install --no-deps --target /tmp/v5 vouch-protocol==5.0.0
    PYTHONPATH=/tmp/v5 python test-vectors/pacing/gen_released.py
"""

import json
import sys
from datetime import datetime, timedelta, timezone
from importlib.metadata import version
from pathlib import Path

import gen_disclosure
import gen_oversight
import gen_prereg
import gen_recursion
import gen_restraint
import generate

from vouch import Signer
from vouch.accountability import transparency
from vouch.keys import generate_identity
from vouch.profiles.pacing import (
    _common,
    _pedersen,
    census,
    custody,
    disclosure,
    fuse,
    load_auth,
    ordering,
    oversight,
    pace,
    prereg,
    recursion,
    redline,
    restraint,
)

OUT = Path(__file__).resolve().parent / "released_5_0_0.json"
AT = datetime(2026, 1, 1, tzinfo=timezone.utc)
PERIOD = "2026-01"
CASES = []


def signer(name: str) -> Signer:
    did = f"did:web:{name}.example"
    held = generate_identity(domain=f"{name}.example")
    return Signer(private_key=held.private_key_jwk, did=did)


def jwk(who: Signer) -> str:
    return json.dumps(generate_public(who))


def generate_public(who: Signer) -> dict:
    held = who.get_public_key_jwk()
    held = json.loads(held) if isinstance(held, str) else held
    return {name: held[name] for name in ("kty", "crv", "x")}


OPERATOR, ISSUER, PROVIDER, LOG = (signer(n) for n in ("operator", "issuer", "provider", "log"))
ALICE, BOB, CONVENOR, EVALUATOR = (signer(n) for n in ("alice", "bob", "convenor", "evaluator"))
DEVICES = [signer("gpu-a"), signer("gpu-b")]
HOLDERS = [signer("holder-1"), signer("holder-2")]


def keys(*people: Signer) -> dict:
    return {who.get_did(): jwk(who) for who in people}


def case(fn: str, answer: dict, **members) -> None:
    request = {"fn": f"pacing.{fn}", **members}
    text = json.dumps({"name": f"{fn.split('.')[-1]}: 5.0.0", "request": request, "answer": answer})
    CASES.append(json.loads(text))


def _census():
    hardware = {"type": "TPM2.0", "evidence": "sha256:hw"}
    enrolled = [
        census.enroll_device(
            OPERATOR, device_did=d.get_did(), device_id=f"dev-{i}", hardware_attestation=hardware
        )
        for i, d in enumerate(DEVICES)
    ]
    known = keys(OPERATOR)
    made, reasons = census.build_census(OPERATOR.get_did(), enrolled, known)
    assert made is not None, reasons
    answer = generate._answer(made, reasons)
    case(
        "census.buildCensus",
        answer,
        operator=OPERATOR.get_did(),
        enrollments=enrolled,
        publicKeys=known,
    )
    gone = census.decommission_device(
        OPERATOR,
        device_did=DEVICES[1].get_did(),
        period="2026-02",
        reason="retired",
        census_commitment=made.commitment_digest,
    )
    chained = census.chain_census(
        made,
        period="2026-02",
        enrollments=[],
        decommissions=[gone],
        prior_enrollments=enrolled,
        public_keys=known,
    )
    assert chained[0] is not None, chained[1]
    case(
        "census.chainCensus",
        generate._answer(*chained),
        prior=answer["census"],
        period="2026-02",
        enrollments=[],
        decommissions=[gone],
        priorEnrollments=enrolled,
        publicKeys=known,
    )
    return made, answer["census"]


def _custody() -> None:
    mandate = custody.compute_mandate(
        ISSUER, operator_did=OPERATOR.get_did(), period=PERIOD, envelope=100
    )
    held = custody.AdmissionController(mandate, jwk(ISSUER), PROVIDER.get_did())
    limit, reason = held.limit()
    about = {
        "mandate": mandate,
        "mandatePublicKey": jwk(ISSUER),
        "providerDid": PROVIDER.get_did(),
    }
    case(
        "custody.admissionLimit",
        {"limit": limit, "reason": reason, "envelope": held.envelope, "ceiling": held.ceiling},
        **about,
    )
    receipt, reason = held.admit(PROVIDER, workload_id="w-1", period=PERIOD, magnitude=10)
    assert reason is None, reason
    case(
        "custody.admit",
        {
            "receipt": {k: v for k, v in receipt.items() if k != "proof"},
            "reason": None,
            "tally": held.tally,
            "admitted": held.admitted,
        },
        **about,
        signerDid=PROVIDER.get_did(),
        workloadId="w-1",
        period=PERIOD,
        magnitude=10,
        validFrom=receipt["validFrom"],
        id=receipt["id"],
    )
    ledger = custody.declared_ledger(
        OPERATOR, period=PERIOD, entries=[{"workload": "w-1", "magnitude": 10}], mandate=mandate
    )
    found = custody.reconcile(
        ledger=ledger,
        receipts=[receipt],
        operator_public_key=jwk(OPERATOR),
        provider_public_keys=keys(PROVIDER),
        mandate=mandate,
        mandate_public_key=jwk(ISSUER),
    )
    assert not found, found
    case(
        "custody.reconcile",
        {"divergences": [d.to_dict() for d in found]},
        ledger=ledger,
        receipts=[receipt],
        operatorPublicKey=jwk(OPERATOR),
        providerPublicKeys=keys(PROVIDER),
        mandate=mandate,
        mandatePublicKey=jwk(ISSUER),
    )


def _disclosure() -> None:
    descriptor = disclosure.open_round(
        CONVENOR,
        round_id="round-1",
        participants=[ALICE.get_did(), BOB.get_did()],
        schema={"metric": "score"},
        closing_index=10,
        reveal_index=20,
        predicate=disclosure.PREDICATE_MAXIMUM,
    )
    commitments, reveals = [], []
    for i, (who, value) in enumerate(((ALICE, 3.0), (BOB, 4.0))):
        blinding = bytes([i + 1] * 32)
        shared = {"descriptor": descriptor, "value": value, "blinding": blinding}
        commitments.append(disclosure.commit_measurement(who, **shared, log_index=2 + i))
        reveals.append(disclosure.reveal_measurement(who, **shared, log_index=11 + i))
    state = disclosure.collect_round(
        descriptor,
        commitments=commitments,
        reveals=reveals,
        participant_public_keys=keys(ALICE, BOB),
        convenor_public_key=jwk(CONVENOR),
        log_size=30,
        allow_asserted_ordering=True,
    )
    assert not state.reasons, state.reasons
    case(
        "disclosure.collectRound",
        gen_disclosure.state_json(state),
        descriptor=descriptor,
        commitments=commitments,
        reveals=reveals,
        participantPublicKeys=keys(ALICE, BOB),
        convenorPublicKey=jwk(CONVENOR),
        logSize=30,
        allowAssertedOrdering=True,
    )


def _fuse() -> None:
    root, registration = _common.mb64(bytes([7] * 32)), _common.mb64(bytes([8] * 32))
    terms = {"baseSteps": 1000, "exponent": 1.0, "checkpointInterval": 500}
    record = fuse.advancement_credential(
        OPERATOR,
        step_id="advance-1",
        increment=1.0,
        reference_point=2.0,
        measurement=3.0,
        log_root=root,
        registration_digest=registration,
        parameters=terms,
    )
    reasons = fuse.check_advancement(
        record, jwk(OPERATOR), log_root=root, registration_digest=registration, parameters=terms
    )
    assert not reasons, reasons
    case(
        "fuse.checkAdvancement",
        {"reasons": reasons},
        credential=record,
        operatorPublicKey=jwk(OPERATOR),
        logRoot=root,
        registrationDigest=registration,
        parameters=terms,
    )


def _oversight() -> None:
    receipts = [
        oversight.oversight_receipt(
            who,
            work_class=work,
            measure=measure,
            period=PERIOD,
            artifact_digests=["uA"],
            nonce=f"n-{i}",
        )
        for i, (who, work, measure) in enumerate(
            ((ALICE, oversight.WORK_HUMAN_REVIEW, 5.0), (BOB, oversight.WORK_ADVERSARIAL, 3.0))
        )
    ]

    def added_up():
        book = oversight.NonceLedger()
        return book, oversight.accumulate(
            receipts,
            step_artifacts=["uA"],
            period=PERIOD,
            public_keys=keys(ALICE, BOB),
            ledger=book,
        )

    book, found = added_up()
    assert not found.reasons, found.reasons
    case(
        "oversight.accumulate",
        {"accumulation": gen_oversight.acc_json(found), "ledger": gen_oversight.book_json(book)},
        receipts=receipts,
        stepArtifacts=["uA"],
        period=PERIOD,
        publicKeys=keys(ALICE, BOB),
    )
    for floors in (None, {oversight.WORK_HUMAN_REVIEW: 1.0}):
        book, found = added_up()
        record = oversight.authorize_step(
            OPERATOR,
            step_id="step-1",
            compute_measure=10.0,
            accumulation=found,
            ratio=0.5,
            class_floors=floors,
            ledger=book,
        )
        reasons = oversight.verify_authorization(record, jwk(OPERATOR), expected_ratio=0.5)
        assert not reasons, reasons
        case(
            "oversight.verifyAuthorization",
            {"reasons": reasons},
            authorization=record,
            publicKey=jwk(OPERATOR),
            expectedRatio=0.5,
        )


def _prereg() -> None:
    config, plan = {"model": "m-1"}, {"evaluations": ["bio"]}
    opens = _common.now_utc().replace(microsecond=0)  # a window never opens in the past
    record = prereg.register_step(
        OPERATOR,
        step_id="step-1",
        configuration=config,
        evaluation_plan=plan,
        min_seconds=60,
        objection_authorities=[ALICE.get_did()],
        opens_at=opens,
    )
    permit = prereg.issue_execution(
        OPERATOR, registration=record, issued_at=opens + timedelta(hours=1)
    )
    objection = prereg.object_to_step(ALICE, registration=record, reason_code="unsafe")
    now = opens + timedelta(hours=2)
    for objections in ([], [objection]):
        more = {"objections": objections, "objectionPublicKeys": keys(ALICE)} if objections else {}
        made = prereg.decide_admission(
            permit,
            record,
            config,
            jwk(OPERATOR),
            objections=objections or None,
            objection_public_keys=keys(ALICE) if objections else None,
            now=now,
            allow_asserted_ordering=True,
        )
        assert made.admitted is not bool(objections), made
        case(
            "prereg.decideAdmission",
            {
                "admitted": made.admitted,
                "reason": made.reason,
                "ordering": made.ordering,
                "windowOpensAt": gen_prereg.time_text(made.window_opens_at),
                "windowClosesAt": gen_prereg.time_text(made.window_closes_at),
            },
            registration=record,
            execution=permit,
            submittedConfiguration=config,
            operatorPublicKey=jwk(OPERATOR),
            now=gen_prereg.time_text(now),
            allowAssertedOrdering=True,
            **more,
        )
    results = prereg.publish_results(OPERATOR, registration=record, results={"bio": 1})
    divergences = prereg.check_results(results, record, jwk(OPERATOR))
    assert not divergences, divergences
    case(
        "prereg.checkResults",
        {"divergences": divergences},
        results=results,
        registration=record,
        operatorPublicKey=jwk(OPERATOR),
    )


def _recursion() -> None:
    first, second = _common.mb64(bytes([1] * 32)), _common.mb64(bytes([2] * 32))
    records = [
        (
            "authorship",
            ALICE,
            recursion.authorship_credential(
                ALICE,
                artifact_digest=first,
                author_class=recursion.CLASS_HUMAN,
                custody_class="human-presence-authenticator",
            ),
        ),
        (
            "authorship",
            BOB,
            recursion.authorship_credential(
                BOB,
                artifact_digest=second,
                author_class=recursion.CLASS_AUTONOMOUS,
                derived_from=[first],
            ),
        ),
        ("review", ALICE, recursion.human_review(ALICE, artifact_digest=second)),
    ]
    graph, given = recursion.AuthorshipGraph(), []
    for add, who, record in records:
        assert getattr(graph, f"add_{add}")(record, jwk(who)), graph.reasons
        given.append({"add": add, "credential": record, "publicKey": jwk(who)})
    far = gen_recursion._distance
    artifacts = [first, second]
    case(
        "recursion.distances",
        {
            "admitted": [True] * len(given),
            "reasons": graph.reasons,
            "distances": {k: far(v) for k, v in graph.distances(artifacts).items()},
            "reviewed": {a: graph.has_human_review(a) for a in artifacts},
            "maxHumanDistance": far(recursion.max_human_distance(graph, artifacts)),
        },
        graph=given,
        artifacts=artifacts,
    )
    step = recursion.step_credential(
        OPERATOR, step_id="step-1", inputs=[second], graph=graph, bound=2
    )
    case(
        "recursion.stepCredential",
        {"credential": {k: v for k, v in step.items() if k != "proof"}},
        operator=OPERATOR.get_did(),
        stepId="step-1",
        inputs=[second],
        graph=given,
        bound=2,
        validFrom=step["validFrom"],
        id=step["id"],
    )
    reasons = recursion.check_step(step, jwk(OPERATOR), graph)
    assert not reasons, reasons
    case(
        "recursion.checkStep",
        {"reasons": reasons},
        step=step,
        operatorPublicKey=jwk(OPERATOR),
        graph=given,
    )


def _log_of(entries):
    """A log of the entries, its signed head, and the head a verifier trusts."""
    tree = transparency.TransparencyLog([ordering._leaf(e) for e in entries])
    head = transparency.sign_tree_head(LOG, tree, log_id="log-1", timestamp=AT)
    spec = {"publicKey": jwk(LOG), "logId": "log-1", "head": head}
    return tree, spec, ordering.TrustedLog(public_key=jwk(LOG), log_id="log-1", head=head)


def _redline() -> None:
    limits = [redline.Threshold("bio", "bio", redline.OP_AT_MOST, 2.5, "halt")]
    made = redline.commit_policy(limits)
    policy = redline.publish_policy(OPERATOR, made)
    reveal = redline.open_threshold(made, "bio")
    reasons = redline.verify_open(reveal, policy, jwk(OPERATOR))
    assert not reasons, reasons
    case(
        "redline.verifyOpen",
        {"reasons": reasons},
        reveal=reveal,
        policy=policy,
        operatorPublicKey=jwk(OPERATOR),
    )
    measured = redline.measurement_record(
        EVALUATOR, measurement="bio", value=1.0, subject_of_measurement="m-1"
    )
    entries = [policy, "a plain entry", measured]
    tree, spec, trusted = _log_of(entries)
    found = redline.check_ordering(
        policy, measured, jwk(OPERATOR), jwk(EVALUATOR), log=trusted, log_entries=entries
    )
    assert not found, found
    case(
        "redline.checkOrdering",
        {"reasons": list(found), "ordering": found.ordering},
        policy=policy,
        measurement=measured,
        operatorPublicKey=jwk(OPERATOR),
        evaluatorPublicKey=jwk(EVALUATOR),
        log=spec,
        logEntries=entries,
    )
    evidence = ordering.log_evidence(tree, 0, spec["head"], entry=policy)
    positions = ordering.proven_positions(policy, evidence, trusted)
    assert [p.index for p in positions] == [0]
    case(
        "ordering.provenPositions",
        {"positions": [{"index": 0, "treeSize": tree.size, "loggedBy": spec["head"]["validFrom"]}]},
        log=spec,
        entry=policy,
        evidence=evidence,
    )
    chain = [
        redline.publish_policy(OPERATOR, made, log_index=0),
        redline.publish_policy(
            OPERATOR,
            redline.commit_policy(limits),
            log_index=1,
            supersedes=made.root,
            supersedes_index=0,
        ),
    ]
    found = redline.verify_amendment_chain(chain, jwk(OPERATOR), allow_asserted_ordering=True)
    assert not found, found
    case(
        "redline.verifyAmendmentChain",
        {"reasons": list(found), "ordering": found.ordering},
        credentials=chain,
        operatorPublicKey=jwk(OPERATOR),
        allowAssertedOrdering=True,
    )


def _restraint(held, held_json) -> None:
    view = restraint.PeriodAccounting(census=held, period=PERIOD)
    workload = restraint.workload_commitment("train-1", bytes([5] * 32))
    records, per_record = [], {}
    for device, magnitude in zip(DEVICES, (30, 20)):
        record, blinding = restraint.work_record(
            device,
            census_commitment=held.commitment_digest,
            period=PERIOD,
            workload=workload,
            magnitude=magnitude,
        )
        assert view.add_record(record, jwk(device)), view.reasons
        records.append({"record": record, "publicKey": jwk(device)})
        per_record[device.get_did()] = (magnitude, blinding)
    accounting = {"census": held_json, "period": PERIOD, "records": records, "absences": []}
    case("restraint.periodAccounting", gen_restraint.view_json(view, [True, True]), **accounting)
    seed = restraint.new_sample_seed()
    case(
        "restraint.seedReveal",
        {"entry": restraint.seed_reveal(seed, period=PERIOD, view=view)},
        seed=seed,
        period=PERIOD,
        accounting=accounting,
    )
    openings = restraint.build_openings(view, per_record)
    case(
        "restraint.buildOpenings",
        {"openings": gen_restraint.openings_json(openings)},
        accounting=accounting,
        perRecord={
            did: {"magnitude": m, "blinding": _pedersen.encode(b)}
            for did, (m, b) in per_record.items()
        },
    )
    record = restraint.attest_restraint(OPERATOR, view, ceiling=60, quota=100, openings=openings)
    case(
        "restraint.attestRestraint",
        {"credential": {k: v for k, v in record.items() if k != "proof"}},
        operator=OPERATOR.get_did(),
        accounting=accounting,
        ceiling=60,
        quota=100,
        openings=gen_restraint.openings_json(openings),
        validFrom=record["validFrom"],
        id=record["id"],
    )
    found = restraint.verify_restraint(record, jwk(OPERATOR), view)
    assert not found, found
    case(
        "restraint.verifyRestraint",
        {"reasons": list(found), "seedBasis": found.seed_basis, "proofCheck": None},
        attestation=record,
        operatorPublicKey=jwk(OPERATOR),
        accounting=accounting,
    )


def _quorum() -> None:
    policy = pace.QuorumPolicy(holders=tuple(h.get_did() for h in HOLDERS), minimum=2)
    shared = {
        "policy": {"holders": list(policy.holders), "minimum": 2},
        "holderPublicKeys": keys(*HOLDERS),
    }
    record = pace.pace_epoch(epoch=1, pace_lambda=0.001, effective_from=AT)
    given = [pace.endorse_epoch(h, record) for h in HOLDERS]
    reasons = pace.verify_epoch(record, given, policy, keys(*HOLDERS))
    assert not reasons, reasons
    case("pace.verifyEpoch", {"reasons": reasons}, record=record, endorsements=given, **shared)
    tensors = [("w", b"\x00\x01\x02")]
    record = load_auth.load_authorization(
        weight_identifier=load_auth.identifier_for(tensors),
        envelope={"maxConsequenceClass": "consequential", "requestsPerMinute": 600},
        decay_lambda=0.0,
        anchored_at=AT,
    )
    given = [load_auth.endorse_authorization(h, record) for h in HOLDERS]
    made = load_auth.check_load(
        record=record,
        endorsements=given,
        policy=policy,
        holder_public_keys=keys(*HOLDERS),
        tensors=tensors,
        deployment_class="elevated",
        at_time=AT + timedelta(days=1),
    )
    assert made.admitted, made.reasons
    case(
        "loadAuth.checkLoad",
        {
            "admitted": made.admitted,
            "standing": made.standing,
            "envelope": made.envelope,
            "reasons": made.reasons,
        },
        record=record,
        endorsements=given,
        tensors=[{"name": "w", "bytes": "AAEC"}],
        deploymentClass="elevated",
        at="2026-01-02T00:00:00Z",
        **shared,
    )


def main() -> int:
    made_by = version("vouch-protocol")
    if made_by != "5.0.0":
        print(f"needs the published 5.0.0 first on the path, not {made_by}")
        return 1
    held = _census()
    _custody()
    _disclosure()
    _fuse()
    _oversight()
    _prereg()
    _recursion()
    _redline()
    _restraint(*held)
    _quorum()
    kept = {"madeBy": f"vouch-protocol {made_by}", "cases": CASES}
    OUT.write_text(json.dumps(kept, indent=1, sort_keys=True) + "\n")
    print(f"wrote {len(CASES)} cases to {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
