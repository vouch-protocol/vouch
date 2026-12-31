#!/usr/bin/env python3
"""
Generate the shared vectors for pacing records with two proofs (``post_quantum.json``).

Each case is one request to a rule that checks signed records, and what Python
answers. Every rule is asked about the same record with both proofs, and with one
of them missing, wrong or made by another key; with ``requirePostQuantum`` left
out, true and false; and with and without the signer's ML-DSA key.

An ML-DSA signature is different on every signing. So the file keeps its own
signatures under ``mldsa``, by what they sign, and ``--check`` rebuilds the file
with them. No secret key is kept: a changed record needs the whole file written
again. The SDKs play ``cases`` alone.

Run:

    PYTHONPATH=. python test-vectors/pacing/gen_post_quantum.py          # write
    PYTHONPATH=. python test-vectors/pacing/gen_post_quantum.py --check  # compare
"""

import contextlib
import copy
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import gen_custody
import gen_disclosure
import gen_fuse
import gen_ordering
import gen_oversight
import gen_prereg
import gen_recursion
import gen_redline
import gen_restraint
import generate
from generate import CHECKS, SIGNED_AT, _decommission, _enroll, _Signer

from vouch.crypto import data_integrity, multikey
from vouch.crypto import data_integrity_hybrid as hybrid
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

OUT = Path(__file__).resolve().parent / "post_quantum.json"
AT = _common.iso(SIGNED_AT)
#: The rules these files reach through the limits module, not in CHECKS.
QUORUM_RULES = ("pacing.pace.verifyEpoch", "pacing.loadAuth.checkLoad")

CASES = []


class Keys:
    """The ML-DSA keys and signatures, made now or read from the file."""

    def __init__(self, stored=None):
        self.secret = {}
        self.public = dict(stored["publicKeys"]) if stored else {}
        self.proofs = dict(stored["signatures"]) if stored else {}
        self.checking = stored is not None

    def of(self, name: str) -> str:
        """The public key held under ``name``: a DID, or a DID's other key."""
        if name not in self.public:
            if self.checking:
                raise KeyError(name)
            public, self.secret[name] = hybrid.generate_mldsa_keypair()
            self.public[name] = multikey.encode_mldsa_public(public)
        return self.public[name]

    def proof(self, credential: dict, signer, name: str) -> dict:
        self.of(name)
        config = {
            "type": "DataIntegrityProof",
            "cryptosuite": hybrid.CRYPTOSUITE_MLDSA44,
            "created": AT,
            "verificationMethod": f"{signer.did}#key-2",
            "proofPurpose": "assertionMethod",
        }
        label = f"{name} {_common.digest_of({'document': credential, 'proof': config})}"
        if label not in self.proofs:
            if self.checking:
                raise KeyError(label)
            made = hybrid.build_dual_proof(
                credential,
                ed25519_private_key=signer._raw_priv,
                mldsa_secret_key=self.secret[name],
                ed25519_verification_method=signer.verification_method_id(),
                created=SIGNED_AT,
            )[1]
            self.proofs[label] = made
            assert {k: made[k] for k in config} == config
        return self.proofs[label]


KEYS = Keys()


@contextlib.contextmanager
def signed_with(make):
    """Every record signed inside gets the proof ``make(credential, signer)``."""
    generate.PROOF.append(make)
    try:
        yield
    finally:
        generate.PROOF.pop()


def eddsa(credential: dict, signer) -> dict:
    return generate._eddsa(credential, signer)


def mldsa(credential: dict, signer) -> dict:
    return KEYS.proof(credential, signer, signer.did)


def both(credential: dict, signer) -> list:
    return [eddsa(credential, signer), mldsa(credential, signer)]


def over_other_content(credential: dict) -> dict:
    return {**credential, "id": f"{credential['id']}-other"}


def another_ed25519(signer) -> _Signer:
    return _Signer(signer.did, 199)


# --- one request to each rule, whose records are signed as signed_with says ---


def _options(request: dict) -> dict:
    return {
        "mldsa_keys": request.get("mldsaKeys"),
        "require_post_quantum": request.get("requirePostQuantum"),
    }


def _census_json(made) -> dict:
    return generate._answer(made, [])["census"]


OPERATOR = _Signer(generate.OPERATOR, 41)
CENSUS_KEYS = {OPERATOR.did: OPERATOR.jwk}


def build_census():
    given = [_enroll(OPERATOR, "gpu-a", 1), _enroll(OPERATOR, "gpu-b", 2)]
    request = {
        "fn": "pacing.census.buildCensus",
        "operator": OPERATOR.did,
        "enrollments": given,
        "publicKeys": CENSUS_KEYS,
    }

    def run(**pq):
        return generate._answer(*census.build_census(OPERATOR.did, given, CENSUS_KEYS, **pq))

    return request, run


def chain_census():
    a, b, c = (_enroll(OPERATOR, name, i) for i, name in enumerate(("gpu-a", "gpu-b", "gpu-c"), 1))
    prior = census.build_census(
        OPERATOR.did,
        [
            {**x, "proof": eddsa({k: v for k, v in x.items() if k != "proof"}, OPERATOR)}
            for x in (a, b)
        ],
        CENSUS_KEYS,
    )[0]
    gone = _decommission(OPERATOR, "gpu-a", "2026-02", 20, prior.commitment_digest)
    request = {
        "fn": "pacing.census.chainCensus",
        "prior": _census_json(prior),
        "period": "2026-02",
        "enrollments": [c],
        "decommissions": [gone],
        "priorEnrollments": [a, b],
        "publicKeys": CENSUS_KEYS,
    }

    def run(**pq):
        return generate._answer(
            *census.chain_census(
                prior,
                period="2026-02",
                enrollments=[c],
                decommissions=[gone],
                prior_enrollments=[a, b],
                public_keys=CENSUS_KEYS,
                **pq,
            )
        )

    return request, run


def _controller(held, **pq):
    return custody.AdmissionController(held, gen_custody.ISSUER.jwk, gen_custody.NORTH.did, **pq)


def admission_limit():
    held = gen_custody.mandate()
    request = {
        "fn": "pacing.custody.admissionLimit",
        "mandate": held,
        "mandatePublicKey": gen_custody.ISSUER.jwk,
        "providerDid": gen_custody.NORTH.did,
    }

    def run(**pq):
        made = _controller(held, **pq)
        found, reason = made.limit()
        return {
            "limit": found,
            "reason": reason,
            "envelope": made.envelope,
            "ceiling": made.ceiling,
        }

    return request, run


def admit():
    held = gen_custody.mandate()
    north = gen_custody.NORTH
    request = {
        "fn": "pacing.custody.admit",
        "mandate": held,
        "mandatePublicKey": gen_custody.ISSUER.jwk,
        "providerDid": north.did,
        "signerDid": north.did,
        "workloadId": "w-1",
        "period": gen_custody.PERIOD,
        "magnitude": 10,
        "validFrom": gen_custody.WHEN,
        "id": gen_custody.ID,
    }

    def run(**pq):
        made = _controller(held, **pq)
        got, reason = made.admit(
            north,
            workload_id="w-1",
            period=gen_custody.PERIOD,
            magnitude=10,
            post_quantum=False,
        )
        return {
            "receipt": None if got is None else gen_custody.bare(got),
            "reason": reason,
            "tally": made.tally,
            "admitted": made.admitted,
        }

    return request, run


def reconcile():
    held = gen_custody.mandate()
    book = gen_custody.ledger([{"workload": "w-1", "magnitude": 10}])
    receipts = [gen_custody.receipt(gen_custody.NORTH, "w-1", 10, 30)]
    keys = {
        "operator_public_key": gen_custody.OPERATOR.jwk,
        "provider_public_keys": gen_custody.KEYS,
        "mandate": held,
        "mandate_public_key": gen_custody.ISSUER.jwk,
    }
    request = {
        "fn": "pacing.custody.reconcile",
        "ledger": book,
        "receipts": receipts,
        "operatorPublicKey": gen_custody.OPERATOR.jwk,
        "providerPublicKeys": gen_custody.KEYS,
        "mandate": held,
        "mandatePublicKey": gen_custody.ISSUER.jwk,
    }

    def run(**pq):
        found = custody.reconcile(ledger=book, receipts=receipts, **keys, **pq)
        return {"divergences": [d.to_dict() for d in found]}

    return request, run


def collect_round():
    record = gen_disclosure.descriptor()
    alice, bob = gen_disclosure.ALICE, gen_disclosure.BOB
    commitments = [
        gen_disclosure.commitment(alice, 3.0, 2, number=2),
        gen_disclosure.commitment(bob, 4.0, 3, number=3),
    ]
    reveals = [
        gen_disclosure.reveal(alice, 3.0, 11, number=4),
        gen_disclosure.reveal(bob, 4.0, 12, number=5),
    ]
    request = {
        "fn": "pacing.disclosure.collectRound",
        "descriptor": record,
        "commitments": commitments,
        "reveals": reveals,
        "participantPublicKeys": gen_disclosure.KEYS,
        "convenorPublicKey": gen_disclosure.CONVENOR.jwk,
        "logSize": 30,
        "allowAssertedOrdering": True,
    }

    def run(**pq):
        return gen_disclosure.state_json(
            disclosure.collect_round(
                record,
                commitments=commitments,
                reveals=reveals,
                participant_public_keys=gen_disclosure.KEYS,
                convenor_public_key=gen_disclosure.CONVENOR.jwk,
                log_size=30,
                allow_asserted_ordering=True,
                **pq,
            )
        )

    return request, run


def check_advancement():
    made = fuse.advancement_credential(
        gen_fuse.OPERATOR,
        step_id="advance-1",
        increment=1.0,
        reference_point=2.0,
        measurement=3.0,
        log_root=gen_fuse.ROOT,
        registration_digest=gen_fuse.REGISTRATION,
        parameters=gen_fuse.SMALL,
    )
    subject = made["credentialSubject"]
    record = generate._sign(gen_fuse.OPERATOR, fuse.ADVANCEMENT_TYPE, subject, 200)
    request = {
        "fn": "pacing.fuse.checkAdvancement",
        "credential": record,
        "operatorPublicKey": gen_fuse.OPERATOR.jwk,
        "logRoot": gen_fuse.ROOT,
        "registrationDigest": gen_fuse.REGISTRATION,
        "parameters": gen_fuse.SMALL,
    }

    def run(**pq):
        return {
            "reasons": fuse.check_advancement(
                record,
                gen_fuse.OPERATOR.jwk,
                log_root=gen_fuse.ROOT,
                registration_digest=gen_fuse.REGISTRATION,
                parameters=gen_fuse.SMALL,
                **pq,
            )
        }

    return request, run


def accumulate():
    receipts = [
        gen_oversight.receipt(gen_oversight.LAB, "n-1", 1),
        gen_oversight.receipt(gen_oversight.AUDITOR, "n-1", 2, independence="external"),
    ]
    request = {
        "fn": "pacing.oversight.accumulate",
        "receipts": receipts,
        "stepArtifacts": ["uA"],
        "period": gen_oversight.PERIOD,
        "publicKeys": gen_oversight.KEYS,
    }

    def run(**pq):
        book = oversight.NonceLedger()
        found = oversight.accumulate(
            receipts,
            step_artifacts=["uA"],
            period=gen_oversight.PERIOD,
            public_keys=gen_oversight.KEYS,
            ledger=book,
            **pq,
        )
        return {
            "accumulation": gen_oversight.acc_json(found),
            "ledger": gen_oversight.book_json(book),
        }

    return request, run


def verify_authorization():
    subject = {
        "id": "step-1",
        "computeMeasure": 10.0,
        "oversightMeasure": 5.0,
        "requiredRatio": 0.5,
    }
    signer = gen_oversight.OPERATOR
    record = generate._sign(signer, oversight.AUTHORIZATION_TYPE, subject, 30)
    request = {
        "fn": "pacing.oversight.verifyAuthorization",
        "authorization": record,
        "publicKey": signer.jwk,
    }

    def run(**pq):
        return {"reasons": oversight.verify_authorization(record, signer.jwk, **pq)}

    return request, run


def decide_admission(object_to=False):
    reg = gen_prereg.registration()
    permit = gen_prereg.execution(reg)
    objections = [gen_prereg.objection(reg)] if object_to else None
    request = {
        "fn": "pacing.prereg.decideAdmission",
        "registration": reg,
        "execution": permit,
        "submittedConfiguration": gen_prereg.CONFIG,
        "operatorPublicKey": gen_prereg.OPERATOR.jwk,
        "now": gen_prereg.moment(500),
        "allowAssertedOrdering": True,
    }
    if objections:
        request.update(objections=objections, objectionPublicKeys=gen_prereg.KEYS)

    def run(**pq):
        made = prereg.decide_admission(
            permit,
            reg,
            gen_prereg.CONFIG,
            gen_prereg.OPERATOR.jwk,
            objections=objections,
            objection_public_keys=gen_prereg.KEYS if objections else None,
            now=_common.parse_iso(request["now"]),
            allow_asserted_ordering=True,
            **pq,
        )
        return {
            "admitted": made.admitted,
            "reason": made.reason,
            "ordering": made.ordering,
            "windowOpensAt": gen_prereg.time_text(made.window_opens_at),
            "windowClosesAt": gen_prereg.time_text(made.window_closes_at),
        }

    return request, run


def check_results():
    signer = gen_prereg.OPERATOR
    reg = gen_prereg.registration(
        evaluationPlan={"evaluations": ["bio"]},
        evaluationPlanDigest={
            "algorithm": "sha-256-jcs",
            "digest": _common.digest_of({"evaluations": ["bio"]}),
        },
    )
    made = prereg.publish_results(signer, registration=reg, results={"bio": 1})
    results = generate._sign(signer, prereg.RESULTS_TYPE, made["credentialSubject"], 4)
    request = {
        "fn": "pacing.prereg.checkResults",
        "results": results,
        "registration": reg,
        "operatorPublicKey": signer.jwk,
    }

    def run(**pq):
        return {"divergences": prereg.check_results(results, reg, signer.jwk, **pq)}

    return request, run


def _records() -> list:
    gen_recursion.NUMBER[0] = 100
    return [
        gen_recursion.authorship(
            gen_recursion.PERSON,
            gen_recursion.A,
            authorClass="human",
            custodyClass="human-presence-authenticator",
        ),
        gen_recursion.authorship(
            gen_recursion.AGENT, gen_recursion.B, derivedFrom=[gen_recursion.A]
        ),
        gen_recursion.review(gen_recursion.PERSON, gen_recursion.B),
    ]


def _graph(records, **pq):
    graph = recursion.AuthorshipGraph(**pq)
    admitted = [
        (graph.add_authorship if r["add"] == "authorship" else graph.add_review)(
            r["credential"], r["publicKey"]
        )
        for r in records
    ]
    return graph, admitted


def distances():
    records = _records()
    artifacts = [gen_recursion.A, gen_recursion.B]
    request = {"fn": "pacing.recursion.distances", "graph": records, "artifacts": artifacts}

    def run(**pq):
        graph, admitted = _graph(records, **pq)
        far = gen_recursion._distance
        return {
            "admitted": admitted,
            "reasons": graph.reasons,
            "distances": {k: far(v) for k, v in graph.distances(artifacts).items()},
            "reviewed": {a: graph.has_human_review(a) for a in artifacts},
            "maxHumanDistance": far(recursion.max_human_distance(graph, artifacts)),
        }

    return request, run


def _step(graph):
    return recursion.step_credential(
        gen_recursion.OPERATOR,
        step_id="step-1",
        inputs=[gen_recursion.B],
        graph=graph,
        bound=2,
        post_quantum=False,
    )


def step_credential():
    records = _records()
    request = {
        "fn": "pacing.recursion.stepCredential",
        "operator": gen_recursion.OPERATOR.did,
        "stepId": "step-1",
        "inputs": [gen_recursion.B],
        "graph": records,
        "bound": 2,
        "validFrom": AT,
        "id": "urn:test:900",
    }

    def run(**pq):
        made = _step(_graph(records, **pq)[0])
        made.pop("proof")
        return {"credential": {**made, "id": "urn:test:900", "validFrom": AT}}

    return request, run


def check_step():
    records = _records()
    signer = gen_recursion.OPERATOR
    plain = _graph(records, mldsa_keys=None, require_post_quantum=False)[0]
    subject = _step(plain)["credentialSubject"]
    step = generate._sign(signer, recursion.STEP_TYPE, subject, 110)
    request = {
        "fn": "pacing.recursion.checkStep",
        "step": step,
        "operatorPublicKey": signer.jwk,
        "graph": records,
    }

    def run(**pq):
        return {"reasons": recursion.check_step(step, signer.jwk, _graph(records, **pq)[0], **pq)}

    return request, run


def verify_open():
    made = gen_redline.policy_of(gen_redline.POLICY)
    policy = gen_redline.policy_credential(1, root=made.root, id=made.root)
    reveal = redline.open_threshold(made, "bio")
    signer = gen_redline.OPERATOR
    request = {
        "fn": "pacing.redline.verifyOpen",
        "reveal": reveal,
        "policy": policy,
        "operatorPublicKey": signer.jwk,
    }
    return request, lambda **pq: {"reasons": redline.verify_open(reveal, policy, signer.jwk, **pq)}


def check_ordering(newer=None):
    """``newer`` signs a policy logged between the first one and the result."""
    policy, result = gen_redline.policy_credential(1), gen_redline.measured(10)
    entries = [policy, result]
    if newer is not None:
        with signed_with(newer):
            entries.insert(1, gen_redline.policy_credential(2))
    log = gen_redline.tree(entries)[2]
    keys = (gen_redline.OPERATOR.jwk, gen_redline.EVALUATOR.jwk)
    request = {
        "fn": "pacing.redline.checkOrdering",
        "policy": policy,
        "measurement": result,
        "operatorPublicKey": keys[0],
        "evaluatorPublicKey": keys[1],
        "log": log,
        "logEntries": entries,
    }

    def run(**pq):
        found = redline.check_ordering(
            policy, result, *keys, log=gen_redline.trusted_log(log), log_entries=entries, **pq
        )
        return {"reasons": list(found), "ordering": found.ordering}

    return request, run


def verify_amendment_chain():
    chain = [
        gen_redline.policy_credential(1, logIndex=0),
        gen_redline.policy_credential(2, supersedes="uRoot1", supersedesLogIndex=0, logIndex=1),
    ]
    signer = gen_redline.OPERATOR
    request = {
        "fn": "pacing.redline.verifyAmendmentChain",
        "credentials": chain,
        "operatorPublicKey": signer.jwk,
        "allowAssertedOrdering": True,
    }

    def run(**pq):
        found = redline.verify_amendment_chain(
            chain, signer.jwk, allow_asserted_ordering=True, **pq
        )
        return {"reasons": list(found), "ordering": found.ordering}

    return request, run


R = gen_restraint


def _work() -> list:
    return [
        R.record("gpu-a", R.W1, 30, 101, chainReveal=R.SECRET),
        R.record("gpu-b", R.W1, 20, 102),
        R.record("gpu-c", R.W2, 7, 103),
    ]


def _gone() -> dict:
    return _decommission(R.OPERATOR, "gpu-d", R.PERIOD, 104)


def _accounting() -> dict:
    return R.accounting(_work(), (_gone(),))


def _view(spec, **pq):
    view = restraint.PeriodAccounting(census=R.CENSUS, period=R.PERIOD, **pq)
    admitted = [view.add_record(one["record"], one["publicKey"]) for one in spec["records"]]
    admitted += [view.add_absence(one["record"], one["publicKey"]) for one in spec["absences"]]
    return view, admitted


LIMITS = {"ceiling": 50, "quota": 100}


def period_accounting():
    spec = _accounting()
    request = {"fn": "pacing.restraint.periodAccounting", **spec}
    return request, lambda **pq: R.view_json(*_view(spec, **pq))


def period_accounting_from_log(alone=()):
    """The period's records as one log lists them. The devices in ``alone``
    append a record with the Ed25519 proof alone."""
    entries = []
    for one in _work():
        device = next(d for d in R.DEVICES.values() if d.did == one["issuer"])
        bare = {k: v for k, v in one.items() if k != "proof"}
        entries.append({**bare, "proof": eddsa(bare, device)} if device.did in alone else one)
    entries.append(_gone())
    log = R.log_spec(entries)
    request = {
        "fn": "pacing.restraint.periodAccounting",
        "census": R.CENSUS_JSON,
        "period": R.PERIOD,
        "log": log,
        "logEntries": entries,
        "devicePublicKeys": R.DEVICE_KEYS,
        "operatorPublicKey": R.OPERATOR.jwk,
    }

    def run(**pq):
        scan, failure = ordering.read_log(R.trusted(log), entries)
        assert scan is not None, failure
        view = restraint.PeriodAccounting.from_log(
            R.CENSUS,
            R.PERIOD,
            scan,
            device_public_keys=R.DEVICE_KEYS,
            operator_public_key=R.OPERATOR.jwk,
            **pq,
        )
        return R.view_json(view, [])

    return request, run


def seed_reveal():
    spec = _accounting()
    request = {
        "fn": "pacing.restraint.seedReveal",
        "seed": R.SEED,
        "period": R.PERIOD,
        "accounting": spec,
    }
    return request, lambda **pq: {
        "entry": restraint.seed_reveal(R.SEED, period=R.PERIOD, view=_view(spec, **pq)[0])
    }


def build_openings():
    spec = _accounting()
    request = {
        "fn": "pacing.restraint.buildOpenings",
        "accounting": spec,
        "perRecord": {
            d: {"magnitude": m, "blinding": _pedersen.encode(b)}
            for d, (m, b) in R.PER_RECORD.items()
        },
    }
    return request, lambda **pq: {
        "openings": R.openings_json(restraint.build_openings(_view(spec, **pq)[0], R.PER_RECORD))
    }


def _attest(spec, **pq) -> dict:
    return restraint.attest_restraint(
        R.OPERATOR, _view(spec, **pq)[0], openings=R.OPENINGS, **LIMITS, post_quantum=False
    )


def attest_restraint():
    spec = _accounting()
    request = {
        "fn": "pacing.restraint.attestRestraint",
        "operator": R.OPERATOR.did,
        "accounting": spec,
        **LIMITS,
        "openings": R.openings_json(R.OPENINGS),
        "validFrom": R.WHEN,
        "id": R.ID,
    }
    return request, lambda **pq: {"credential": R.bare(_attest(spec, **pq))}


def verify_restraint():
    spec = _accounting()
    with signed_with(eddsa):
        plain = _attest(_accounting(), mldsa_keys=None, require_post_quantum=False)
    subject = plain["credentialSubject"]
    made = generate._sign(R.OPERATOR, restraint.RESTRAINT_TYPE, subject, 200)
    request = {
        "fn": "pacing.restraint.verifyRestraint",
        "attestation": made,
        "operatorPublicKey": R.OPERATOR.jwk,
        "accounting": spec,
    }

    def run(**pq):
        found = restraint.verify_restraint(made, R.OPERATOR.jwk, _view(spec, **pq)[0], **pq)
        return {"reasons": list(found), "seedBasis": found.seed_basis, "proofCheck": None}

    return request, run


HOLDERS = [_Signer(f"did:web:holder-{i}.example", 101 + i) for i in range(3)]
HOLDER_KEYS = {h.did: h.jwk for h in HOLDERS}
QUORUM = pace.QuorumPolicy(holders=tuple(HOLDER_KEYS), minimum=2)
QUORUM_JSON = {"holders": list(QUORUM.holders), "minimum": QUORUM.minimum}


def _endorsed(make, record, kind) -> list:
    return [
        generate._sign(h, kind, make(h, record, post_quantum=False)["credentialSubject"], 40 + i)
        for i, h in enumerate(HOLDERS[:2])
    ]


def verify_epoch():
    record = pace.pace_epoch(epoch=1, pace_lambda=0.001, effective_from=SIGNED_AT)
    given = _endorsed(pace.endorse_epoch, record, pace.ENDORSEMENT_TYPE)
    request = {
        "fn": "pacing.pace.verifyEpoch",
        "record": record,
        "endorsements": given,
        "policy": QUORUM_JSON,
        "holderPublicKeys": HOLDER_KEYS,
    }
    return request, lambda **pq: {
        "reasons": pace.verify_epoch(record, given, QUORUM, HOLDER_KEYS, **pq)
    }


def check_load():
    tensors = [("w", b"\x00\x01\x02")]
    record = load_auth.load_authorization(
        weight_identifier=load_auth.identifier_for(tensors),
        envelope={"maxConsequenceClass": "consequential", "requestsPerMinute": 600},
        decay_lambda=0.0,
        anchored_at=SIGNED_AT,
    )
    given = _endorsed(
        load_auth.endorse_authorization, record, load_auth.AUTHORIZATION_ENDORSEMENT_TYPE
    )
    request = {
        "fn": "pacing.loadAuth.checkLoad",
        "record": record,
        "endorsements": given,
        "policy": QUORUM_JSON,
        "holderPublicKeys": HOLDER_KEYS,
        "tensors": [{"name": "w", "bytes": "AAEC"}],
        "deploymentClass": "elevated",
        "at": "2026-01-02T00:00:00Z",
    }

    def run(**pq):
        made = load_auth.check_load(
            record=record,
            endorsements=given,
            policy=QUORUM,
            holder_public_keys=HOLDER_KEYS,
            tensors=tensors,
            deployment_class="elevated",
            at_time=datetime(2026, 1, 2, tzinfo=timezone.utc),
            **pq,
        )
        return {
            "admitted": made.admitted,
            "standing": made.standing,
            "envelope": made.envelope,
            "reasons": made.reasons,
        }

    return request, run


RULES = [
    build_census,
    chain_census,
    admission_limit,
    admit,
    reconcile,
    collect_round,
    check_advancement,
    accumulate,
    verify_authorization,
    decide_admission,
    check_results,
    distances,
    step_credential,
    check_step,
    verify_open,
    check_ordering,
    verify_amendment_chain,
    period_accounting,
    period_accounting_from_log,
    seed_reveal,
    build_openings,
    attest_restraint,
    verify_restraint,
    verify_epoch,
    check_load,
]


# --- the cases --------------------------------------------------------------


def issuers(value) -> set:
    """Every DID that signed a record somewhere in ``value``, log heads aside."""
    if isinstance(value, list):
        return set().union(*map(issuers, value)) if value else set()
    if not isinstance(value, dict):
        return set()
    found = set().union(*map(issuers, value.values())) if value else set()
    if "proof" in value and "issuer" in value and "SignedTreeHead" not in value["type"]:
        found.add(value["issuer"])
    return found


def unsigned(value):
    """``value`` with no proofs in it."""
    if isinstance(value, list):
        return [unsigned(one) for one in value]
    if isinstance(value, dict):
        return {k: unsigned(v) for k, v in value.items() if k != "proof"}
    return value


def case(name: str, make, *, proofs=both, keys="given", **options) -> dict:
    """One request and what Python answers. ``keys`` is the ``mldsaKeys`` sent:
    those of every signer (``"given"``), none (None), or the map itself."""
    with signed_with(proofs):
        request, run = make()
    request = copy.deepcopy(request)
    if keys == "given":
        keys = {did: KEYS.of(did) for did in sorted(issuers(request))}
    if keys is not None:
        request["mldsaKeys"] = keys
    request.update(options)
    entry = {"name": f"{request['fn'].split('.')[-1]}: {name}", "request": request}
    try:
        entry["answer"] = json.loads(json.dumps(run(**_options(request)), allow_nan=False))
    except _common.PacingError as exc:
        entry["error"] = str(exc)
    except (TypeError, ValueError, AttributeError):
        entry["error"] = ""
    CASES.append(entry)
    return entry


def _every_rule() -> None:
    for make in RULES:
        good = case("both proofs", make)
        alone = case("the Ed25519 proof alone", make, proofs=eddsa)
        case("both proofs and no ML-DSA key given", make, keys=None)
        unset = case(
            "the Ed25519 proof alone and no ML-DSA key given", make, proofs=eddsa, keys=None
        )
        asked = case(
            "the Ed25519 proof alone, with both asked for",
            make,
            proofs=eddsa,
            keys=None,
            requirePostQuantum=True,
        )
        relaxed = case(
            "the Ed25519 proof alone, with the opt-out",
            make,
            proofs=eddsa,
            keys=None,
            requirePostQuantum=False,
        )
        assert "answer" in good, good
        assert unsigned(good["answer"]) == unsigned(relaxed["answer"]), good["name"]
        assert unset["answer"] == relaxed["answer"], good["name"]
        for refused in (alone, asked):
            assert unsigned(good["answer"]) != unsigned(refused.get("answer")), good["name"]


def _every_proof() -> None:
    """A record read by the issuer it names, and records read by a DID the
    caller gave, with each proof missing, wrong or made by another key."""
    other = "did:web:another.example"
    for make in (verify_authorization, accumulate):
        for name, proofs in (
            ("the ML-DSA proof alone", mldsa),
            ("a set with the Ed25519 proof alone", lambda c, s: [eddsa(c, s)]),
            ("a set with the ML-DSA proof alone", lambda c, s: [mldsa(c, s)]),
            ("an empty set", lambda c, s: []),
            ("the ML-DSA proof first", lambda c, s: both(c, s)[::-1]),
            ("the Ed25519 proof twice", lambda c, s: [eddsa(c, s), eddsa(c, s)]),
            ("three proofs", lambda c, s: [*both(c, s), mldsa(c, s)]),
            (
                "an ML-DSA proof of other content",
                lambda c, s: [eddsa(c, s), mldsa(over_other_content(c), s)],
            ),
            (
                "an Ed25519 proof of other content",
                lambda c, s: [eddsa(over_other_content(c), s), mldsa(c, s)],
            ),
            (
                "an ML-DSA proof from another key",
                lambda c, s: [eddsa(c, s), KEYS.proof(c, s, f"{s.did} another key")],
            ),
            (
                "an Ed25519 proof from another key",
                lambda c, s: [eddsa(c, another_ed25519(s)), mldsa(c, s)],
            ),
            (
                "an ML-DSA proof cut short",
                lambda c, s: [eddsa(c, s), dict(mldsa(c, s), proofValue="uAAAA")],
            ),
        ):
            case(name, make, proofs=proofs)
            case(f"{name}, with the opt-out", make, proofs=proofs, requirePostQuantum=False)
        opt_out = {"requirePostQuantum": False}
        case("both proofs, asked for by name", make, requirePostQuantum=True)
        case("both proofs, asked for by name, no key", make, keys=None, requirePostQuantum=True)
        case(
            "an ML-DSA proof from another key and no ML-DSA key given",
            make,
            proofs=lambda c, s: [eddsa(c, s), KEYS.proof(c, s, f"{s.did} another key")],
            keys=None,
        )
        case("both proofs, with the opt-out", make, **opt_out)
        case("both proofs, with the opt-out and no ML-DSA key", make, keys=None, **opt_out)
        case(
            "an ML-DSA proof from another key, with the opt-out and no ML-DSA key",
            make,
            proofs=lambda c, s: [eddsa(c, s), KEYS.proof(c, s, f"{s.did} another key")],
            keys=None,
            **opt_out,
        )
        case(
            "the ML-DSA proof alone, with the opt-out and no ML-DSA key",
            make,
            proofs=mldsa,
            keys=None,
            **opt_out,
        )
        case("the Ed25519 proof alone, with the opt-out and its key", make, proofs=eddsa, **opt_out)
        for name, proofs in (("both proofs", both), ("the Ed25519 proof alone", eddsa)):
            for suffix, options in (("", {}), (", with the opt-out", opt_out)):
                case(
                    f"{name} and only another signer's key{suffix}",
                    make,
                    proofs=proofs,
                    keys={other: KEYS.of(other)},
                    **options,
                )
        case("no ML-DSA keys in the map", make, keys={})
        case("a key that is not a Multikey", make, keys={other: "uAAAA"})
        case("a key that is not text", make, keys={other: 5})
        case("keys as a list", make, keys=[KEYS.of(other)])
        case("an opt-out that is text", make, requirePostQuantum="false")
        case("an opt-out that is a number", make, requirePostQuantum=0)


def _counted_against() -> None:
    """A record that only counts against something is seen on its Ed25519 proof."""
    opt_out = {"requirePostQuantum": False}
    for name, proofs in (("both proofs", both), ("the Ed25519 proof alone", eddsa)):
        for suffix, options in (("", {}), (" and the opt-out", opt_out)):
            keys = None if proofs is eddsa and options else "given"

            def objected(proofs=proofs):
                request, run = decide_admission(object_to=True)
                with signed_with(proofs):
                    request["objections"][0] = gen_prereg.objection(request["registration"])
                return request, run

            case(f"an objection with {name}{suffix}", objected, keys=keys, **options)
    case("superseded by a newer policy", lambda: check_ordering(newer=both))
    case(
        "superseded by a policy with the Ed25519 proof alone",
        lambda: check_ordering(newer=eddsa),
    )
    first = R.DEVICES["gpu-a"].did
    case(
        "from a log where one record has the Ed25519 proof alone",
        lambda: period_accounting_from_log(alone=(first,)),
    )


def _tree_heads() -> None:
    """The tree heads of a trusted log, signed as its records are."""
    o = gen_ordering
    log, other = o.LOG, f"{o.LOG.did} another key"
    ours = {"mldsaPublicKey": KEYS.of(log.did)}

    def signed(head, make):
        bare = {k: v for k, v in head.items() if k != "proof"}
        return {**bare, "proof": make(bare, log)}

    def another_name(c, s):
        first, second = both(c, s)
        return [first, dict(second, verificationMethod="did:web:another.example#key-2")]

    def ask(name, make, *, older=None, **rule):
        now, old = signed(o.NOW, make), signed(o.OLD, older or make)
        spec = {**o.trusted(now), **rule}
        evidence = ordering.log_evidence(o.TREE, 0, old, trusted_head=now)

        def held():
            return ordering.TrustedLog(
                public_key=spec["publicKey"],
                log_id=spec["logId"],
                head=now,
                mldsa_public_key=spec.get("mldsaPublicKey"),
                require_post_quantum=spec.get("requirePostQuantum"),
            )

        for fn, members, run in (
            ("headFailure", {}, lambda: {"reason": held().head_failure()}),
            (
                "provenPositions",
                {"entry": o.A, "evidence": evidence},
                lambda: {
                    "positions": o.positions_json(
                        ordering.proven_positions(o.A, evidence, held()), evidence
                    )
                },
            ),
        ):
            request = {"fn": f"pacing.ordering.{fn}", "log": spec, **members}
            entry = {"name": f"{fn}: {name}", "request": copy.deepcopy(request)}
            try:
                entry["answer"] = json.loads(json.dumps(run(), allow_nan=False))
            except _common.PacingError as exc:
                entry["error"] = str(exc)
            CASES.append(entry)

    ask("both proofs", both, **ours)
    ask("both proofs, asked for by name", both, **ours, requirePostQuantum=True)
    ask("both proofs and no ML-DSA key given", both)
    ask("both proofs, with the opt-out and no ML-DSA key", both, requirePostQuantum=False)
    ask("the Ed25519 proof alone", eddsa, **ours)
    ask(
        "the Ed25519 proof alone, with the opt-out and the key",
        eddsa,
        **ours,
        requirePostQuantum=False,
    )
    ask("the Ed25519 proof alone and no ML-DSA key given", eddsa)
    ask("the Ed25519 proof alone, with both asked for", eddsa, requirePostQuantum=True)
    ask("an older head with the Ed25519 proof alone", both, older=eddsa, **ours)
    ask("the ML-DSA proof alone", mldsa, **ours)
    ask(
        "an ML-DSA proof from another key",
        lambda c, s: [eddsa(c, s), KEYS.proof(c, s, other)],
        **ours,
    )
    ask("another log's ML-DSA key", both, mldsaPublicKey=KEYS.of(other))
    ask(
        "an Ed25519 proof from another key",
        lambda c, s: [eddsa(c, another_ed25519(s)), mldsa(c, s)],
        **ours,
    )
    ask("an ML-DSA proof that names another DID", another_name, **ours)
    ask("an ML-DSA key that is not one", both, mldsaPublicKey="uAAAA")
    ask("a rule that is text", both, **ours, requirePostQuantum="false")


def build(stored=None) -> str:
    global KEYS
    KEYS = Keys(stored)
    CASES.clear()
    _every_rule()
    _every_proof()
    _counted_against()
    _tree_heads()
    covered = {entry["request"]["fn"] for entry in CASES}
    missing = CHECKS.union(QUORUM_RULES) - covered
    assert not missing, missing
    kept = {"publicKeys": KEYS.public, "signatures": KEYS.proofs}
    return json.dumps({"cases": CASES, "mldsa": kept}, indent=1, sort_keys=True) + "\n"


def main() -> int:
    if "--check" in sys.argv[1:]:
        stored = json.loads(OUT.read_text())["mldsa"]
        try:
            same = build(stored) == OUT.read_text()
        except KeyError as missing:
            print(f"no stored signature for {missing}")
            same = False
        if not same:
            print(f"{OUT} is out of date. Run {__file__}")
            return 1
        return 0
    OUT.write_text(build())
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
