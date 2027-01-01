#!/usr/bin/env python3
"""
Generate the shared proof of restraint vectors (``restraint.json``).

Python is the reference. Each case is one ``pacing.restraint.*`` request and
either the answer Python gives, or the words of its refusal. New records are
compared without the proof, because the host signs. Seeds, blindings and salts
here are test material only.

Run:

    PYTHONPATH=. python test-vectors/pacing/gen_restraint.py          # write
    PYTHONPATH=. python test-vectors/pacing/gen_restraint.py --check  # compare
"""

# Each lambda below runs inside the loop turn that makes it.
# ruff: noqa: B023
import base64
import copy
import json
import sys
import uuid
from pathlib import Path

from generate import SIGNED_AT, _Signer, _decommission, _enroll, _sign

from vouch.accountability import transparency
from vouch.crypto import data_integrity
from vouch.heartbeat.canary import CanaryChainError, compute_commitment
from vouch.profiles.pacing import _common, _pedersen, census
from vouch.profiles.pacing import ordering
from vouch.profiles.pacing import restraint as r

OUT = Path(__file__).resolve().parent / "restraint.json"
WHEN = _common.iso(SIGNED_AT)
ID = f"urn:uuid:{uuid.UUID(int=900)}"
PERIOD = "2026-02"

OPERATOR = _Signer("did:web:operator.example", 41)
LOG = _Signer("did:web:log.example", 43)
NAMES = ("gpu-a", "gpu-b", "gpu-c", "gpu-d")
DEVICES = {name: _Signer(f"did:web:{name}.example", 71 + i) for i, name in enumerate(NAMES)}
DEVICE_KEYS = {d.did: d.jwk for d in DEVICES.values()}

ENROLLED = [_enroll(OPERATOR, name, i) for i, name in enumerate(NAMES, 1)]
CENSUS, _ = census.build_census(OPERATOR.did, ENROLLED, {OPERATOR.did: OPERATOR.jwk})
CENSUS_JSON = {
    "operator": CENSUS.operator,
    "root": CENSUS.root,
    "cardinality": CENSUS.cardinality,
    "deviceDids": list(CENSUS.device_dids),
    "commitment": CENSUS.commitment,
    "commitmentDigest": CENSUS.commitment_digest,
}

SALT = bytes(range(16))
W1 = r.workload_commitment("train-1", SALT)
W2 = r.workload_commitment("train-2", SALT)
SECRET = "u" + base64.urlsafe_b64encode(bytes([5] * 32)).rstrip(b"=").decode()
SEED = base64.urlsafe_b64encode(bytes([9] * 32)).rstrip(b"=").decode()
OTHER_SEED = base64.urlsafe_b64encode(bytes([8] * 40)).rstrip(b"=").decode()

CASES = []


def case(name: str, request: dict, run) -> None:
    """One request, and what Python answers or raises."""
    entry = {"name": name, "request": copy.deepcopy(request)}
    try:
        entry["answer"] = json.loads(json.dumps(run(), allow_nan=False))
    except (_common.PacingError, CanaryChainError) as exc:
        entry["error"] = str(exc)
    except (TypeError, ValueError, AttributeError):
        entry["error"] = ""
    CASES.append(entry)


def bare(credential: dict) -> dict:
    """A credential with no proof, at the fixed time and id."""
    return {
        **{k: v for k, v in credential.items() if k != "proof"},
        "validFrom": WHEN,
        "id": ID,
    }


def blinding(number: int) -> int:
    return (_pedersen.Q // 7) * (number % 7) + number


def record(name: str, handle: str, magnitude: int, number: int, **change) -> dict:
    device = DEVICES[name]
    made, _ = r.work_record(
        device,
        census_commitment=CENSUS.commitment_digest,
        period=PERIOD,
        workload=handle,
        magnitude=magnitude,
        blinding=blinding(number),
    )
    subject = {**made["credentialSubject"], **change}
    subject = {k: v for k, v in subject.items() if v != "<gone>"}
    return _sign(device, r.WORK_RECORD_TYPE, subject, number)


A = record("gpu-a", W1, 30, 101, chainReveal=SECRET)
B = record("gpu-b", W1, 20, 102)
C = record("gpu-c", W2, 7, 103)
GONE = _decommission(OPERATOR, "gpu-d", PERIOD, 104)
PER_RECORD = {
    DEVICES["gpu-a"].did: (30, blinding(101)),
    DEVICES["gpu-b"].did: (20, blinding(102)),
    DEVICES["gpu-c"].did: (7, blinding(103)),
}


def item(rec, key=None) -> dict:
    if key is None:
        subject = rec.get("credentialSubject") if isinstance(rec, dict) else None
        did = subject.get("id") if isinstance(subject, dict) else None
        key = DEVICE_KEYS.get(did, DEVICES["gpu-a"].jwk) if isinstance(did, str) else None
    return {"record": rec, "publicKey": key}


def accounting(records=(A, B, C), absences=(GONE,)) -> dict:
    return {
        "census": CENSUS_JSON,
        "period": PERIOD,
        "records": [item(x) for x in records],
        "absences": [{"record": x, "publicKey": OPERATOR.jwk} for x in absences],
    }


def view_of(spec: dict):
    view = r.PeriodAccounting(census=CENSUS, period=spec["period"])
    admitted = [view.add_record(i["record"], i["publicKey"]) for i in spec.get("records", [])]
    admitted += [view.add_absence(i["record"], i["publicKey"]) for i in spec.get("absences", [])]
    return view, admitted


def view_json(view, admitted, prior=None) -> dict:
    return {
        "admitted": admitted,
        "records": view.records,
        "absences": view.absences,
        "reasons": view.reasons,
        "completenessReasons": view.completeness_reasons(),
        "brokenContinuity": view.check_continuity(prior) if prior else [],
        "periodRoot": view.period_root(),
        "workloadAggregates": {
            k: _pedersen.encode(v) for k, v in view.workload_aggregates().items()
        },
        "workloadRecordCounts": view.workload_record_counts(),
        "totalCommitment": _pedersen.encode(view.total_commitment()),
        "totalRecordCount": view.total_record_count(),
        "firstRecordIndex": view.first_record_index(),
        "lastRecordIndex": view.last_record_index(),
    }


# The verifier's log.


def log_spec(entries) -> dict:
    """A trusted log whose head covers every entry, the same on every run."""
    tree = transparency.TransparencyLog([ordering._leaf(e) for e in entries])
    head = {
        "@context": [_common.VC_CONTEXT_V2, _common.VOUCH_CONTEXT_V1],
        "type": ["VerifiableCredential", "SignedTreeHead"],
        "id": f"urn:uuid:{uuid.UUID(int=800 + len(entries))}",
        "issuer": LOG.did,
        "validFrom": "2026-01-01T00:00:30Z",
        "credentialSubject": {
            "logId": "log-1",
            "treeSize": len(entries),
            "rootHash": _common.mb64(transparency.merkle_tree_hash(tree._entries)),
        },
    }
    head["proof"] = data_integrity.build_proof(
        head, LOG._raw_priv, LOG.verification_method_id(), created=SIGNED_AT
    )
    return {"publicKey": LOG.jwk, "logId": "log-1", "head": head}


def trusted(spec: dict):
    return ordering.TrustedLog(
        public_key=spec["publicKey"], log_id="log-1", head=spec["head"], require_post_quantum=False
    )


COMMIT = r.seed_commitment(SEED, period=PERIOD)
REVEAL = r.seed_reveal(SEED, period=PERIOD)
ENTRIES = [COMMIT, A, B, "a plain entry", C, GONE, REVEAL]


def _records() -> None:
    for name, workload, salt in (
        ("a workload", "train-1", SALT),
        ("a long salt", "w", bytes(40)),
        ("a short salt", "w", bytes(15)),
        ("no workload", "", SALT),
    ):
        case(
            f"workloadCommitment: {name}",
            {
                "fn": "pacing.restraint.workloadCommitment",
                "workloadId": workload,
                "salt": _common.mb64(salt),
            },
            lambda: {"workload": r.workload_commitment(workload, salt)},
        )

    for name, extra in (
        ("plain", {}),
        ("with a chain", {"chainCommitment": "uAAAA", "chainReveal": "uBBBB"}),
        ("an empty chain", {"chainCommitment": "", "chainReveal": ""}),
        ("the largest magnitude", {"magnitude": _pedersen.MAX_MAGNITUDE - 1}),
        ("at the cap", {"magnitude": _pedersen.MAX_MAGNITUDE}),
        ("a negative magnitude", {"magnitude": -1}),
        ("a float magnitude", {"magnitude": 1.0}),
        ("a bool magnitude", {"magnitude": True}),
        ("no census", {"censusCommitment": ""}),
        ("no period", {"period": ""}),
        ("no workload", {"workload": ""}),
    ):
        args = {
            "censusCommitment": CENSUS.commitment_digest,
            "period": PERIOD,
            "workload": W1,
            "magnitude": 12,
            **extra,
        }

        def run():
            made, scalar = r.work_record(
                DEVICES["gpu-a"],
                census_commitment=args["censusCommitment"],
                period=args["period"],
                workload=args["workload"],
                magnitude=args["magnitude"],
                blinding=blinding(5),
                chain_commitment=args.get("chainCommitment"),
                chain_reveal=args.get("chainReveal"),
            )
            return {"credential": bare(made), "blinding": _pedersen.encode(scalar)}

        case(
            f"workRecord: {name}",
            {
                "fn": "pacing.restraint.workRecord",
                "device": DEVICES["gpu-a"].did,
                **args,
                "blinding": _pedersen.encode(blinding(5)),
                "validFrom": WHEN,
                "id": ID,
            },
            run,
        )


def _accounting() -> None:
    changed = copy.deepcopy(A)
    changed["credentialSubject"]["workload"] = W2
    second = record("gpu-a", W2, 1, 105)
    stranger = _sign(
        _Signer("did:web:gpu-z.example", 79),
        r.WORK_RECORD_TYPE,
        {**A["credentialSubject"], "id": "did:web:gpu-z.example"},
        106,
    )
    other_census = record("gpu-b", W1, 1, 107, censusCommitment="uOTHER")
    other_period = record("gpu-b", W1, 1, 108, period="2026-01")
    by_another = _sign(DEVICES["gpu-b"], r.WORK_RECORD_TYPE, A["credentialSubject"], 109)
    no_handle = record("gpu-b", W1, 1, 110, workload="<gone>")

    specs = [
        ("a complete period", accounting(), None),
        ("nothing", accounting((), ()), None),
        ("the same record twice", accounting((A, A), (GONE, GONE)), None),
        ("two records for a device", accounting((A, second), ()), None),
        (
            "a record and an absence",
            accounting(absences=(_decommission(OPERATOR, "gpu-a", PERIOD, 111),)),
            None,
        ),
        ("a changed record", accounting((changed, "text", stranger), ()), None),
        ("another census and period", accounting((other_census, other_period), ()), None),
        ("signed by another device", accounting((by_another,), ()), None),
        ("a record with no workload", accounting((no_handle,), ()), None),
        (
            "absences that do not count",
            accounting(
                (),
                (
                    _decommission(OPERATOR, "gpu-d", "2026-01", 112),
                    _decommission(OPERATOR, "gpu-z", PERIOD, 113),
                    _decommission(DEVICES["gpu-a"], "gpu-d", PERIOD, 114),
                    A,
                ),
            ),
            None,
        ),
        (
            "continuity holds",
            accounting(),
            {DEVICES["gpu-a"].did: compute_commitment(bytes([5] * 32))},
        ),
        (
            "continuity broken",
            accounting(),
            {
                DEVICES["gpu-b"].did: compute_commitment(bytes([5] * 32)),
                DEVICES["gpu-a"].did: compute_commitment(bytes([6] * 32)),
                "did:web:gpu-z.example": "",
            },
        ),
        ("an empty prior commitment", accounting(), {DEVICES["gpu-a"].did: ""}),
    ]
    for name, spec, prior in specs:
        request = {"fn": "pacing.restraint.periodAccounting", **spec}
        if prior is not None:
            request["priorCommitments"] = prior
        case(
            f"periodAccounting: {name}",
            request,
            lambda: view_json(*view_of(spec), prior),
        )

    for name, entries in (
        ("from the log", ENTRIES),
        ("from a log with other entries", [A, changed, other_period, stranger, A, GONE, second]),
        ("from a log with an unread entry", [json.dumps(B), other_census, C]),
        ("from a log with a number for a type", [{"type": 5}]),
    ):
        spec = log_spec(entries)

        def run():
            scan, failure = ordering.read_log(trusted(spec), entries)
            assert scan is not None, failure
            view = r.PeriodAccounting.from_log(
                CENSUS,
                PERIOD,
                scan,
                device_public_keys=DEVICE_KEYS,
                operator_public_key=OPERATOR.jwk,
            )
            return view_json(view, [])

        case(
            f"periodAccounting: {name}",
            {
                "fn": "pacing.restraint.periodAccounting",
                "census": CENSUS_JSON,
                "period": PERIOD,
                "log": spec,
                "logEntries": entries,
                "devicePublicKeys": DEVICE_KEYS,
                "operatorPublicKey": OPERATOR.jwk,
            },
            run,
        )


def _seeds() -> None:
    bad = [
        ("short", SEED[:-4]),
        ("not base64url", SEED[:-1] + "="),
        ("spare bits set", SEED[:-1] + "B"),
        ("one letter over", SEED + "AA"),
        ("too long", "A" * 1028),
        ("not text", 5),
    ]
    for name, seed in [("a seed", SEED), ("a longer seed", OTHER_SEED), *bad]:
        case(
            f"seedDigest: {name}",
            {"fn": "pacing.restraint.seedDigest", "seed": seed},
            lambda: {"seedDigest": r.seed_digest(seed)},
        )
    for name, seed, period in (
        ("a period", SEED, PERIOD),
        ("no period", SEED, ""),
        ("a bad seed", "short", PERIOD),
    ):
        case(
            f"seedCommitment: {name}",
            {"fn": "pacing.restraint.seedCommitment", "seed": seed, "period": period},
            lambda: {"entry": r.seed_commitment(seed, period=period)},
        )
    for name, seed, period, spec in (
        ("no view", SEED, PERIOD, None),
        ("a complete period", SEED, PERIOD, accounting()),
        ("an incomplete period", SEED, PERIOD, accounting((A,), ())),
        ("another period", SEED, "2026-03", accounting()),
        ("no period", SEED, "", None),
    ):
        request = {"fn": "pacing.restraint.seedReveal", "seed": seed, "period": period}
        if spec is not None:
            request["accounting"] = spec
        case(
            f"seedReveal: {name}",
            request,
            lambda: {
                "entry": r.seed_reveal(
                    seed, period=period, view=None if spec is None else view_of(spec)[0]
                )
            },
        )
    for name, root, period in (("a root", "uROOT", PERIOD), ("no root", "", PERIOD)):
        case(
            f"sampleSeedFor: {name}",
            {
                "fn": "pacing.restraint.sampleSeedFor",
                "verifierSeed": SEED,
                "period": period,
                "periodRoot": root,
            },
            lambda: {"seedRoot": r.sample_seed_for(SEED, period=period, period_root=root)},
        )
    handles = ["w-5", "w-1", "w-3", "w-2", "w-4", "w-1", "é"]
    for name, seed_root, size in (
        ("none", "uS", 0),
        ("a negative size", "uS", -3),
        ("two", "uS", 2),
        ("four", "uT", 4),
        ("all", "uS", 6),
        ("more than all", "uS", 60),
        ("no seed root", "", 1),
    ):
        case(
            f"sampleWorkloads: {name}",
            {
                "fn": "pacing.restraint.sampleWorkloads",
                "seedRoot": seed_root,
                "handles": handles,
                "sampleSize": size,
            },
            lambda: {"selected": r.sample_workloads(seed_root, handles, size)},
        )

    for name, policy, count in (
        ("default", None, 9),
        ("no workloads", None, 0),
        ("a tenth of thirty", {"minSampleFraction": 0.1}, 30),
        ("a third", {"minSampleFraction": 1 / 3}, 9),
        ("seven tenths", {"minSampleFraction": 0.7}, 10),
        ("a tiny share", {"minSampleFraction": 1e-300}, 1000),
        ("a small share of many", {"minSampleFraction": 1.5e-7}, 100_000_000),
        ("a smallest count", {"minSampleFraction": 0.1, "minSampleSize": 5}, 30),
        ("a count above all", {"minSampleSize": 50}, 3),
        ("a zero count", {"minSampleSize": 0}, 3),
        ("a bool count", {"minSampleSize": True}, 3),
        ("a zero share", {"minSampleFraction": 0}, 3),
        ("a share above one", {"minSampleFraction": 1.5}, 3),
        ("an unknown mode", {"allowedModes": ["b", "a", "external-proof"]}, 3),
        ("an empty seed", {"sampleSeed": ""}, 3),
        ("an empty backend", {"allowedBackends": [""]}, 3),
        ("a negative ceiling", {"maxCeiling": -1}, 3),
        ("a float quota", {"maxQuota": 1.0}, 3),
    ):
        request = {"fn": "pacing.restraint.requiredSampleSize", "workloadCount": count}
        if policy is not None:
            request["policy"] = policy
        case(
            f"requiredSampleSize: {name}",
            request,
            lambda: {"sampleSize": r.required_sample_size(policy_of(policy), count)},
        )


def policy_of(spec):
    if spec is None:
        return r.DEFAULT_POLICY
    names = {
        "allowedModes": "allowed_modes",
        "minSampleSize": "min_sample_size",
        "minSampleFraction": "min_sample_fraction",
        "sampleSeed": "sample_seed",
        "allowOperatorSeed": "allow_operator_seed",
        "allowedBackends": "allowed_backends",
        "maxCeiling": "max_ceiling",
        "maxQuota": "max_quota",
    }
    return r.RestraintPolicy(**{names[k]: v for k, v in spec.items()})


def openings_json(openings) -> list:
    return [
        {"workload": w, "magnitude": m, "blinding": _pedersen.encode(b)}
        for w, (m, b) in sorted(openings.items())
    ]


VIEW = view_of(accounting())[0]
OPENINGS = r.build_openings(VIEW, PER_RECORD)
TOTAL = (57, _pedersen.aggregate_blindings(b for _, b in OPENINGS.values()))


def attest_args(**change) -> dict:
    return {"ceiling": 50, "quota": 100, "openings": openings_json(OPENINGS), **change}


def attest(args: dict, spec: dict) -> dict:
    kwargs = {"ceiling": args["ceiling"], "quota": args["quota"]}
    for name, python in (
        ("mode", "mode"),
        ("seedRoot", "seed_root"),
        ("sampleSize", "sample_size"),
        ("externalProof", "external_proof"),
    ):
        if name in args:
            kwargs[python] = args[name]
    if "openings" in args:
        kwargs["openings"] = {
            o["workload"]: (o["magnitude"], _pedersen.decode(o["blinding"]))
            for o in args["openings"]
        }
    if "totalOpening" in args:
        total = args["totalOpening"]
        kwargs["total_opening"] = (total["magnitude"], _pedersen.decode(total["blinding"]))
    return r.attest_restraint(OPERATOR, view_of(spec)[0], **kwargs)


def _openings() -> None:
    for name, spec, per in (
        ("every record", accounting(), PER_RECORD),
        ("a record with no amount", accounting(), {DEVICES["gpu-a"].did: (1, 1)}),
        ("no records", accounting((), ()), {}),
        (
            "a record with no workload",
            accounting((record("gpu-b", W1, 1, 110, workload="<gone>"),), ()),
            {DEVICES["gpu-b"].did: (1, 1)},
        ),
    ):
        case(
            f"buildOpenings: {name}",
            {
                "fn": "pacing.restraint.buildOpenings",
                "accounting": spec,
                "perRecord": {
                    d: {"magnitude": m, "blinding": _pedersen.encode(b)}
                    for d, (m, b) in per.items()
                },
            },
            lambda: {"openings": openings_json(r.build_openings(view_of(spec)[0], per))},
        )

    total = {"magnitude": 57, "blinding": _pedersen.encode(TOTAL[1])}
    proof = {"backend": "range", "bytes": "uAA"}
    one = openings_json(OPENINGS)[:1]
    seed_root = r.sample_seed_for(SEED, period=PERIOD, period_root=VIEW.period_root())
    for name, args, spec in (
        ("every workload", attest_args(), accounting()),
        ("float limits", attest_args(ceiling=50.7, quota=100.2), accounting()),
        ("a given total", attest_args(openings=one, totalOpening=total), accounting()),
        ("a total is needed", attest_args(openings=one), accounting()),
        ("no openings", attest_args(openings=[]), accounting()),
        ("no records", attest_args(), accounting((), ())),
        ("a negative ceiling", attest_args(ceiling=-1), accounting()),
        ("an unknown mode", attest_args(mode="guess"), accounting()),
        (
            "sampled",
            attest_args(mode="sampled-opening", seedRoot=seed_root, sampleSize=2),
            accounting(),
        ),
        (
            "a sample of one",
            attest_args(mode="sampled-opening", seedRoot="uS", sampleSize=1, totalOpening=total),
            accounting(),
        ),
        (
            "sampled with no openings",
            attest_args(mode="sampled-opening", seedRoot="uS", sampleSize=2, openings=[]),
            accounting(),
        ),
        ("sampled with no seed", attest_args(mode="sampled-opening", sampleSize=2), accounting()),
        (
            "sampled with no size",
            attest_args(mode="sampled-opening", seedRoot="uS"),
            accounting(),
        ),
        (
            "an external proof",
            attest_args(mode="external-proof", externalProof=proof, totalOpening=total),
            accounting(),
        ),
        (
            "a proof with no backend",
            attest_args(mode="external-proof", externalProof={"backend": ""}),
            accounting(),
        ),
    ):
        case(
            f"attestRestraint: {name}",
            {
                "fn": "pacing.restraint.attestRestraint",
                "operator": OPERATOR.did,
                "accounting": spec,
                **args,
                "validFrom": WHEN,
                "id": ID,
            },
            lambda: {"credential": bare(attest(args, spec))},
        )


def attestation(number=200, spec=None, args=None, **change) -> dict:
    made = attest(args or attest_args(), spec or accounting())
    subject = {**made["credentialSubject"], **change}
    subject = {k: v for k, v in subject.items() if v != "<gone>"}
    return _sign(OPERATOR, r.RESTRAINT_TYPE, subject, number)


def verify(name, made, spec=None, *, policy=None, seed=None, entries=None, proofs=None, raw=None):
    """A verifyRestraint case. ``proofs`` maps a backend name to what it
    answers; the request carries each answer under the key of the proof check
    the backend was given. ``raw`` is a ``proofResults`` sent as it is."""
    spec = spec or accounting()
    request = {
        "fn": "pacing.restraint.verifyRestraint",
        "attestation": made,
        "operatorPublicKey": OPERATOR.jwk,
        "accounting": spec,
    }
    if policy is not None:
        request["policy"] = policy
    if seed is not None:
        request["sampleSeed"] = seed
    log = None
    if entries is not None:
        log = log_spec(entries)
        request.update(log=log, logEntries=entries, devicePublicKeys=DEVICE_KEYS)

    def check(backends):
        r.clear_proof_backends()
        for backend, answer in backends.items():
            r.register_proof_backend(backend, answer)
        try:
            return r.verify_restraint(
                made,
                OPERATOR.jwk,
                view_of(spec)[0],
                policy=None if policy is None else policy_of(policy),
                sample_seed=seed,
                log=None if log is None else trusted(log),
                log_entries=entries,
                device_public_keys=None if log is None else DEVICE_KEYS,
            )
        finally:
            r.clear_proof_backends()

    # What the attestation's backend is asked, when Python reaches it: the
    # core gives it back as proofCheck, under the digest of the rest.
    asked = []
    proof = (
        made.get("credentialSubject", {}).get("predicateProof") if isinstance(made, dict) else None
    )
    named = proof.get("backend", "") if isinstance(proof, dict) else ""
    try:
        if isinstance(named, str):
            check({named: lambda p, params, n=named: asked.append((n, p, params)) or False})
    except (_common.PacingError, CanaryChainError, TypeError, ValueError, AttributeError):
        pass
    proof_check = None
    if asked:
        backend, given, params = asked[0]
        proof_check = {"backend": backend, "proof": given, "params": params}
        proof_check["key"] = _common.digest_of(proof_check)
    if raw is not None:
        request["proofResults"] = raw
    elif proofs is not None:
        key = proof_check["key"] if proof_check else None
        request["proofResults"] = {key: proofs[named]} if key and named in proofs else {}

    def run():
        backends = {}
        for backend, accepted in (proofs or {}).items():
            backends[backend] = lambda p, params, ok=accepted: ok
        found = check(backends)
        return {"reasons": list(found), "seedBasis": found.seed_basis, "proofCheck": proof_check}

    case(f"verifyRestraint: {name}", request, run)


def _verify() -> None:
    good = attestation()
    bad_opening = openings_json(OPENINGS)
    bad_opening[0]["magnitude"] += 1
    total = good["credentialSubject"]["totalOpening"]

    verify("holds", good)
    verify("changed after signing", {**good, "id": "urn:other"})
    verify("another view", good, accounting((A, B), ()))
    verify("another census and period", attestation(censusCommitment="uX", period="2026-01"))
    verify("no ceiling", attestation(ceiling="<gone>"))
    verify("a float quota", attestation(quota=100.5))
    verify("above the policy", good, policy={"maxCeiling": 49, "maxQuota": 99})
    verify("within the policy", good, policy={"maxCeiling": 50, "maxQuota": 100})
    verify("an unknown mode", attestation(disclosureMode="guess"))
    verify("no mode", attestation(disclosureMode="<gone>"))
    verify("a mode that is a list", attestation(disclosureMode=[]))
    verify("a mode not allowed", good, policy={"allowedModes": ["sampled-opening"]})
    verify("a ceiling exceeded", attestation(ceiling=40))
    verify("a quota exceeded", attestation(quota=56))
    verify("no total", attestation(totalOpening="<gone>"))
    verify("a wrong total", attestation(totalOpening={**total, "magnitude": 58}))
    verify("a total that is huge", attestation(totalOpening={**total, "magnitude": 2**60}))
    verify("a total with no blinding", attestation(totalOpening={"magnitude": 57}))
    verify("a wrong opening", attestation(openings=bad_opening))
    verify("a workload left closed", attestation(openings=openings_json(OPENINGS)[:1]))
    verify("openings that are text", attestation(openings="x"))
    verify(
        "openings that cannot be read",
        attestation(
            openings=[
                "x",
                {"workload": 1},
                {"workload": "w-unknown", "magnitude": 1},
                {"workload": W1, "magnitude": -1},
                {"workload": W1, "magnitude": 50, "blinding": "x"},
                *openings_json(OPENINGS),
                *openings_json(OPENINGS),
            ]
        ),
    )
    verify("a period with no records", attestation(spec=accounting((), ())), accounting((), ()))

    root = VIEW.period_root()
    seed_root = r.sample_seed_for(SEED, period=PERIOD, period_root=root)
    sampled_args = attest_args(mode="sampled-opening", seedRoot=seed_root, sampleSize=2)
    sampled = attestation(201, args=sampled_args)
    verify("sampled, with the log", sampled, seed=SEED, entries=ENTRIES)
    verify("sampled, no log", sampled, seed=SEED)
    verify("sampled, no seed", sampled)
    verify("sampled, a fixed seed", sampled, policy={"sampleSeed": SEED})
    verify("sampled, the operator's seed", sampled, policy={"allowOperatorSeed": True})
    verify(
        "sampled, the operator's seed is empty",
        attestation(202, args=sampled_args, seedRoot=""),
        policy={"allowOperatorSeed": True},
    )
    verify("sampled, a bad seed given", sampled, seed="short")
    verify("sampled, an unknown entry", sampled, seed=SEED, entries=[*ENTRIES[:-1], "{ }", REVEAL])
    verify("sampled, not committed", sampled, seed=OTHER_SEED, entries=ENTRIES)
    verify("sampled, no commitment", sampled, seed=SEED, entries=ENTRIES[1:])
    verify(
        "sampled, committed late",
        sampled,
        seed=SEED,
        entries=[A, COMMIT, B, C, GONE, REVEAL],
    )
    reused = r.seed_commitment(SEED, period="2026-01")
    verify("sampled, a seed used before", sampled, seed=SEED, entries=[reused, *ENTRIES])
    verify("sampled, a later period's seed", sampled, seed=SEED, entries=[*ENTRIES, reused])
    verify("sampled, no reveal", sampled, seed=SEED, entries=ENTRIES[:-1])
    verify(
        "sampled, revealed before committed",
        sampled,
        seed=SEED,
        entries=[REVEAL, *ENTRIES[:-1]],
    )
    verify(
        "sampled, a record after the reveal",
        sampled,
        seed=SEED,
        entries=[COMMIT, A, B, GONE, REVEAL, C],
    )
    verify(
        "sampled, another seed root",
        attestation(203, args=sampled_args, seedRoot="uS"),
        seed=SEED,
        entries=ENTRIES,
    )
    small = attest_args(
        mode="sampled-opening",
        seedRoot=seed_root,
        sampleSize=1,
        totalOpening={"magnitude": 57, "blinding": _pedersen.encode(TOTAL[1])},
    )
    one = attestation(204, args=small)
    verify("sampled, too few", one, seed=SEED, entries=ENTRIES)
    verify(
        "sampled, half is enough",
        one,
        policy={"minSampleFraction": 0.5},
        seed=SEED,
        entries=ENTRIES,
    )
    verify(
        "sampled, the wrong workload opened",
        attestation(205, args=sampled_args, sampleSize=1),
        seed=SEED,
        entries=ENTRIES,
        policy={"minSampleFraction": 0.5},
    )
    verify(
        "sampled, no sample size",
        attestation(206, args=sampled_args, sampleSize="<gone>", openings="x"),
        seed=SEED,
        entries=ENTRIES,
    )
    verify(
        "sampled, openings that are text",
        attestation(207, args=sampled_args, openings="x"),
        seed=SEED,
        entries=ENTRIES,
    )
    verify("the log does not match", sampled, seed=SEED, entries=ENTRIES)
    CASES[-1]["request"]["logEntries"] = ENTRIES[:3]
    CASES[-1]["answer"] = {
        "reasons": [ordering.REASON_LOG_SCAN_MISMATCH],
        "seedBasis": None,
        "proofCheck": None,
    }

    proof = {"backend": "range", "bytes": "uAA"}
    external = attestation(
        208,
        args=attest_args(
            mode="external-proof",
            externalProof=proof,
            totalOpening={"magnitude": 57, "blinding": _pedersen.encode(TOTAL[1])},
        ),
    )
    allowed = {"allowedBackends": ["range"]}
    verify("a backend not allowed", external, proofs={"range": True})
    verify("no backend registered", external, policy=allowed)
    verify("a proof accepted", external, policy=allowed, proofs={"range": True})
    reused = CASES[-1]["request"]["proofResults"]
    verify("a proof rejected", external, policy=allowed, proofs={"range": False})
    # An answer counts only under the key of this proof over these numbers: a
    # bare answer for the backend name, or one for another proof, is no answer.
    verify("an answer for the backend name", external, policy=allowed, raw={"range": True})
    other = attestation(
        210,
        args=attest_args(
            mode="external-proof",
            externalProof={**proof, "proof": "uAnother"},
            totalOpening=external["credentialSubject"]["totalOpening"],
        ),
    )
    verify("an answer for another proof", other, policy=allowed, raw=reused)
    verify(
        "an answer for other numbers",
        external,
        accounting((A, B), ()),
        policy=allowed,
        raw=reused,
    )
    verify(
        "a proof that is text",
        attestation(209, predicateProof="x", disclosureMode="external-proof"),
        policy=allowed,
    )


def main() -> int:
    _records()
    _accounting()
    _seeds()
    _openings()
    _verify()
    text = json.dumps({"cases": CASES}, indent=2, sort_keys=False) + "\n"
    if "--check" in sys.argv:
        if not OUT.exists() or OUT.read_text() != text:
            print(f"{OUT.name} is not what Python gives; run {Path(__file__).name}")
            return 1
        return 0
    OUT.write_text(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
