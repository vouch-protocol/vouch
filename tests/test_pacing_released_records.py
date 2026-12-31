"""Pacing records made by the published 5.0.0, checked with no option set.

The file is written once, by the 5.0.0 package itself
(test-vectors/pacing/gen_released.py). The other languages play the same cases.
"""

import copy
import json
from pathlib import Path

import pytest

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

pytestmark = pytest.mark.post_quantum_default

FILE = Path(__file__).resolve().parents[1] / "test-vectors" / "pacing" / "released_5_0_0.json"
CASES = json.loads(FILE.read_text())["cases"]


class Holder:
    """Signs as ``did`` with a throwaway key: these cases read what others signed."""

    def __init__(self, did):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        self.did, self._raw_priv = did, Ed25519PrivateKey.generate()

    def get_did(self):
        return self.did

    def verification_method_id(self):
        return f"{self.did}#key-1"


def _held(r):
    return census.Census(
        operator=r["operator"],
        root=r["root"],
        cardinality=r["cardinality"],
        device_dids=tuple(r["deviceDids"]),
    )


def _view(r):
    view = restraint.PeriodAccounting(census=_held(r["census"]), period=r["period"])
    for one in r["records"]:
        assert view.add_record(one["record"], one["publicKey"]), view.reasons
    return view


def _graph(records):
    graph = recursion.AuthorshipGraph()
    for one in records:
        assert getattr(graph, f"add_{one['add']}")(one["credential"], one["publicKey"])
    return graph


def _log(r):
    return ordering.TrustedLog(public_key=r["publicKey"], log_id=r["logId"], head=r["head"])


def _controller(r):
    return custody.AdmissionController(r["mandate"], r["mandatePublicKey"], r["providerDid"])


def _quorum(r):
    policy = r["policy"]
    return pace.QuorumPolicy(holders=tuple(policy["holders"]), minimum=policy["minimum"])


def _openings(items):
    return {o["workload"]: (o["magnitude"], _pedersen.decode(o["blinding"])) for o in items}


def _build_census(r):
    return census.build_census(r["operator"], r["enrollments"], r["publicKeys"])


def _chain_census(r):
    return census.chain_census(
        _held(r["prior"]),
        period=r["period"],
        enrollments=r["enrollments"],
        decommissions=r["decommissions"],
        prior_enrollments=r["priorEnrollments"],
        public_keys=r["publicKeys"],
    )


def _reconcile(r):
    return custody.reconcile(
        ledger=r["ledger"],
        receipts=r["receipts"],
        operator_public_key=r["operatorPublicKey"],
        provider_public_keys=r["providerPublicKeys"],
        mandate=r["mandate"],
        mandate_public_key=r["mandatePublicKey"],
    )


def _collect_round(r):
    return disclosure.collect_round(
        r["descriptor"],
        commitments=r["commitments"],
        reveals=r["reveals"],
        participant_public_keys=r["participantPublicKeys"],
        convenor_public_key=r["convenorPublicKey"],
        log_size=r["logSize"],
        allow_asserted_ordering=True,
    )


def _decide(r):
    return prereg.decide_admission(
        r["execution"],
        r["registration"],
        r["submittedConfiguration"],
        r["operatorPublicKey"],
        objections=r.get("objections"),
        objection_public_keys=r.get("objectionPublicKeys"),
        now=_common.parse_iso(r["now"]),
        allow_asserted_ordering=True,
    )


def _check_load(r):
    return load_auth.check_load(
        record=r["record"],
        endorsements=r["endorsements"],
        policy=_quorum(r),
        holder_public_keys=r["holderPublicKeys"],
        tensors=[("w", b"\x00\x01\x02")],
        deployment_class=r["deploymentClass"],
        at_time=_common.parse_iso(r["at"]),
    )


def _accumulate(r):
    return oversight.accumulate(
        r["receipts"],
        step_artifacts=r["stepArtifacts"],
        period=r["period"],
        public_keys=r["publicKeys"],
        ledger=oversight.NonceLedger(),
    )


def _step(r):
    return recursion.step_credential(
        Holder(r["operator"]),
        step_id=r["stepId"],
        inputs=r["inputs"],
        graph=_graph(r["graph"]),
        bound=r["bound"],
    )


def _attest(r):
    return restraint.attest_restraint(
        Holder(r["operator"]),
        _view(r["accounting"]),
        ceiling=r["ceiling"],
        quota=r["quota"],
        openings=_openings(r["openings"]),
    )


def _admit(r):
    return _controller(r).admit(
        Holder(r["signerDid"]),
        workload_id=r["workloadId"],
        period=r["period"],
        magnitude=r["magnitude"],
    )


# What each rule is asked, and how its answer is compared with 5.0.0's.
RULES = {
    "census.buildCensus": lambda r, a: (
        _build_census(r)[0].commitment_digest == a["census"]["commitmentDigest"]
    ),
    "census.chainCensus": lambda r, a: (
        _chain_census(r)[0].commitment_digest == a["census"]["commitmentDigest"]
    ),
    "custody.admissionLimit": lambda r, a: _controller(r).limit() == (a["limit"], a["reason"]),
    "custody.admit": lambda r, a: (
        _admit(r)[0]["credentialSubject"] == a["receipt"]["credentialSubject"]
    ),
    "custody.reconcile": lambda r, a: _reconcile(r) == a["divergences"] == [],
    "disclosure.collectRound": lambda r, a: _collect_round(r).reasons == a["reasons"] == [],
    "fuse.checkAdvancement": lambda r, a: (
        fuse.check_advancement(
            r["credential"],
            r["operatorPublicKey"],
            log_root=r["logRoot"],
            registration_digest=r["registrationDigest"],
            parameters=r["parameters"],
        )
        == a["reasons"]
    ),
    "oversight.accumulate": lambda r, a: _accumulate(r).total == a["accumulation"]["total"],
    "oversight.verifyAuthorization": lambda r, a: (
        oversight.verify_authorization(
            r["authorization"], r["publicKey"], expected_ratio=r["expectedRatio"]
        )
        == a["reasons"]
    ),
    "prereg.decideAdmission": lambda r, a: (
        (_decide(r).admitted, _decide(r).reason) == (a["admitted"], a["reason"])
    ),
    "prereg.checkResults": lambda r, a: (
        prereg.check_results(r["results"], r["registration"], r["operatorPublicKey"])
        == a["divergences"]
    ),
    "recursion.distances": lambda r, a: (
        _graph(r["graph"]).distances(r["artifacts"]) == a["distances"]
    ),
    "recursion.stepCredential": lambda r, a: (
        _step(r)["credentialSubject"] == a["credential"]["credentialSubject"]
    ),
    "recursion.checkStep": lambda r, a: (
        recursion.check_step(r["step"], r["operatorPublicKey"], _graph(r["graph"])) == a["reasons"]
    ),
    "redline.verifyOpen": lambda r, a: (
        redline.verify_open(r["reveal"], r["policy"], r["operatorPublicKey"]) == a["reasons"]
    ),
    "redline.checkOrdering": lambda r, a: (
        redline.check_ordering(
            r["policy"],
            r["measurement"],
            r["operatorPublicKey"],
            r["evaluatorPublicKey"],
            log=_log(r["log"]),
            log_entries=r["logEntries"],
        )
        == a["reasons"]
    ),
    "redline.verifyAmendmentChain": lambda r, a: (
        redline.verify_amendment_chain(
            r["credentials"], r["operatorPublicKey"], allow_asserted_ordering=True
        )
        == a["reasons"]
    ),
    "ordering.provenPositions": lambda r, a: (
        [p.index for p in ordering.proven_positions(r["entry"], r["evidence"], _log(r["log"]))]
        == [p["index"] for p in a["positions"]]
    ),
    "restraint.periodAccounting": lambda r, a: _view(r).period_root() == a["periodRoot"],
    "restraint.seedReveal": lambda r, a: (
        restraint.seed_reveal(r["seed"], period=r["period"], view=_view(r["accounting"]))
        == a["entry"]
    ),
    "restraint.buildOpenings": lambda r, a: (
        restraint.build_openings(
            _view(r["accounting"]),
            {
                did: (one["magnitude"], _pedersen.decode(one["blinding"]))
                for did, one in r["perRecord"].items()
            },
        )
        == _openings(a["openings"])
    ),
    "restraint.attestRestraint": lambda r, a: (
        _attest(r)["credentialSubject"] == a["credential"]["credentialSubject"]
    ),
    "restraint.verifyRestraint": lambda r, a: (
        restraint.verify_restraint(r["attestation"], r["operatorPublicKey"], _view(r["accounting"]))
        == a["reasons"]
    ),
    "pace.verifyEpoch": lambda r, a: (
        pace.verify_epoch(r["record"], r["endorsements"], _quorum(r), r["holderPublicKeys"])
        == a["reasons"]
    ),
    "loadAuth.checkLoad": lambda r, a: _check_load(r).admitted is a["admitted"] is True,
}


@pytest.mark.parametrize("case", CASES, ids=lambda case: case["request"]["fn"])
def test_a_record_made_by_5_0_0_gets_the_same_answer(case):
    request = copy.deepcopy(case["request"])
    assert RULES[request["fn"][len("pacing.") :]](request, case["answer"])


def test_every_rule_that_reads_records_has_a_case():
    assert {case["request"]["fn"][len("pacing.") :] for case in CASES} == set(RULES)
