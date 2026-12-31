#!/usr/bin/env python3
"""
Generate the shared pre-registered step vectors (``prereg.json``).

Python is the reference. Each case is one ``pacing.prereg.*`` request and
either the answer Python gives, or the words of its refusal. Builders are
compared without the proof, because the host signs.

Run:

    PYTHONPATH=. python test-vectors/pacing/gen_prereg.py          # write
    PYTHONPATH=. python test-vectors/pacing/gen_prereg.py --check  # compare
"""

# Each lambda below runs inside the loop turn that makes it.
# ruff: noqa: B023
import copy
import json
import sys
import uuid
from datetime import timedelta
from pathlib import Path

from generate import OTHER_DIGITS, SIGNED_AT, _Signer, _sign

from vouch.accountability import transparency
from vouch.crypto import data_integrity
from vouch.profiles.pacing import _common
from vouch.profiles.pacing import ordering as o
from vouch.profiles.pacing import prereg as p

OUT = Path(__file__).resolve().parent / "prereg.json"
WHEN = _common.iso(SIGNED_AT)
ID = f"urn:uuid:{uuid.UUID(int=900)}"

OPERATOR = _Signer("did:web:operator.example", 71)
AUTHORITY = _Signer("did:web:authority.example", 72)
LOG = _Signer("did:web:log.example", 73)
KEYS = {AUTHORITY.did: AUTHORITY.jwk, OPERATOR.did: OPERATOR.jwk}

CASES = []


def case(name: str, request: dict, run) -> None:
    """One request, and what Python answers or raises."""
    entry = {"name": name, "request": copy.deepcopy(request)}
    try:
        entry["answer"] = json.loads(json.dumps(run(), allow_nan=False))
    except _common.PacingError as exc:
        entry["error"] = str(exc)
    except (TypeError, ValueError, AttributeError, OverflowError):
        entry["error"] = ""
    CASES.append(entry)


def bare(credential: dict) -> dict:
    """A credential with no proof, at the fixed time and id."""
    return {
        "credential": {
            **{k: v for k, v in credential.items() if k != "proof"},
            "validFrom": WHEN,
            "id": ID,
        }
    }


def moment(seconds: float) -> str:
    """The time ``seconds`` after the fixed one, with a fraction when it has one."""
    at = SIGNED_AT + timedelta(seconds=seconds)
    text = at.strftime("%Y-%m-%dT%H:%M:%S")
    return f"{text}.{at.microsecond:06d}Z" if at.microsecond else f"{text}Z"


def time_text(value):
    if value is None:
        return None
    return moment((value - SIGNED_AT).total_seconds())


CONFIG = {"model": "m-1", "steps": 1000, "rate": 0.5}
PLAN = {"evaluations": ["bio", "cyber", 3, True, 1.5, None]}


def subject_for(**change) -> dict:
    """A registration's subject, with members changed or (``"<gone>"``) left out."""
    subject = {
        "id": "step-1",
        "operator": OPERATOR.did,
        "configuration": CONFIG,
        "evaluationPlan": PLAN,
        "configurationDigest": {
            "algorithm": "sha-256-jcs",
            "digest": _common.digest_of(CONFIG),
        },
        "evaluationPlanDigest": {"algorithm": "sha-256-jcs", "digest": _common.digest_of(PLAN)},
        "challengeWindow": {
            "minSeconds": 100,
            "opensAt": WHEN,
            "objectionAuthorities": [AUTHORITY.did],
        },
    }
    subject.update(change)
    return {k: v for k, v in subject.items() if v != "<gone>"}


def registration(signer=OPERATOR, **change) -> dict:
    return _sign(signer, p.REGISTRATION_TYPE, subject_for(**change), 1)


def execution(reg, signer=OPERATOR, **change) -> dict:
    registered = reg["credentialSubject"]
    subject = {
        "id": "step-1",
        "operator": OPERATOR.did,
        "registration": _common.content_digest_of(reg),
        "configurationDigest": registered.get("configurationDigest"),
        "evaluationPlanDigest": registered.get("evaluationPlanDigest"),
    }
    subject.update(change)
    subject = {k: v for k, v in subject.items() if v != "<gone>"}
    return _sign(signer, p.EXECUTION_TYPE, subject, 2)


def objection(reg, signer=AUTHORITY, **change) -> dict:
    subject = {
        "id": _common.content_digest_of(reg),
        "objector": signer.did,
        "step": "step-1",
        "reasonCode": "risk",
    }
    subject.update(change)
    subject = {k: v for k, v in subject.items() if v != "<gone>"}
    return _sign(signer, p.OBJECTION_TYPE, subject, 3)


def _digests() -> None:
    values = [
        ("a configuration", CONFIG),
        ("empty", {}),
        ("a list", [1]),
        ("text", "x"),
        ("null", None),
        ("no evaluations", {"evaluations": []}),
        ("evaluations that are zero", {"evaluations": 0}),
        ("one evaluation", {"evaluations": "bio", "note": 1.0}),
        ("a float written in full digits", {"evaluations": "bio", "pad": 1e20}),
    ]
    for name, value in values:
        case(
            f"configuration digest: {name}",
            {"fn": "pacing.prereg.configurationDigest", "configuration": value},
            lambda: {"digest": p.configuration_digest(value)},
        )
        case(
            f"plan digest: {name}",
            {"fn": "pacing.prereg.evaluationPlanDigest", "evaluationPlan": value},
            lambda: {"digest": p.evaluation_plan_digest(value)},
        )
        case(
            f"registration digest: {name}",
            {"fn": "pacing.prereg.registrationDigest", "registration": value},
            lambda: {"digest": p.registration_digest(value)},
        )


def _builders() -> None:
    base = {
        "stepId": "step-1",
        "configuration": CONFIG,
        "evaluationPlan": PLAN,
        "minSeconds": 100,
        "objectionAuthorities": [AUTHORITY.did],
    }
    for name, change in (
        ("plain", {}),
        ("with what it replaces", {"supersedes": "uOld", "logReference": {"log": "l"}}),
        ("with empty extras", {"supersedes": "", "logReference": {}}),
        ("a window of half a second", {"minSeconds": 0.5}),
        ("a window that is true", {"minSeconds": True}),
        ("a window with a fraction", {"minSeconds": 90.9}),
        ("no window", {"minSeconds": 0}),
        ("a negative window", {"minSeconds": -5}),
        ("a window that is text", {"minSeconds": "5"}),
        ("no authorities", {"objectionAuthorities": []}),
        ("an empty configuration", {"configuration": {}}),
        ("an empty plan", {"evaluationPlan": {}}),
    ):
        args = {**base, **change}
        case(
            f"register: {name}",
            {
                "fn": "pacing.prereg.registerStep",
                "operator": OPERATOR.did,
                "opensAt": moment(0.25),
                "id": ID,
                **args,
            },
            lambda: bare(
                p.register_step(
                    OPERATOR,
                    step_id=args["stepId"],
                    configuration=args["configuration"],
                    evaluation_plan=args["evaluationPlan"],
                    min_seconds=args["minSeconds"],
                    objection_authorities=args["objectionAuthorities"],
                    opens_at=SIGNED_AT + timedelta(seconds=0.25),
                    supersedes=args.get("supersedes"),
                    log_reference=args.get("logReference"),
                )
            ),
        )

    reg = registration()
    for name, record, reason, statement in (
        ("plain", reg, "risk", ""),
        ("with a statement", reg, "risk", "not yet"),
        ("no reason", reg, "", ""),
        ("a reason that is a number", reg, 3, ""),
        ("a registration with no subject", {"a": 1}, "risk", ""),
        ("a registration that is text", "x", "risk", ""),
    ):
        case(
            f"object: {name}",
            {
                "fn": "pacing.prereg.objectToStep",
                "objector": AUTHORITY.did,
                "registration": record,
                "reasonCode": reason,
                "statement": statement,
                "validFrom": WHEN,
                "id": ID,
            },
            lambda: bare(
                p.object_to_step(
                    AUTHORITY, registration=record, reason_code=reason, statement=statement
                )
            ),
        )

    for name, record, extra in (
        ("plain", reg, {}),
        ("with its place", reg, {"logIndex": 3, "logTreeSize": 4.9, "inclusionProof": ["uA"]}),
        ("a place of zero", reg, {"logIndex": 0, "inclusionProof": []}),
        ("a registration with no digests", {"credentialSubject": {}}, {}),
        ("digests that are null", {"credentialSubject": {"configurationDigest": None}}, {}),
        ("digests that are text", {"credentialSubject": {"configurationDigest": "x"}}, {}),
        ("no subject", {}, {}),
    ):
        case(
            f"issue: {name}",
            {
                "fn": "pacing.prereg.issueExecution",
                "operator": OPERATOR.did,
                "registration": record,
                "validFrom": WHEN,
                "id": ID,
                **extra,
            },
            lambda: bare(
                p.issue_execution(
                    OPERATOR,
                    registration=record,
                    log_index=extra.get("logIndex"),
                    log_tree_size=extra.get("logTreeSize"),
                    inclusion_proof=extra.get("inclusionProof"),
                    issued_at=SIGNED_AT,
                )
            ),
        )

    for name, window in (
        ("plain", {"opensAt": WHEN, "minSeconds": 100}),
        ("a fraction of a second", {"opensAt": moment(0.5), "minSeconds": 1.7}),
        ("no minimum", {"opensAt": WHEN}),
        ("a minimum that is text", {"opensAt": WHEN, "minSeconds": " 1_0 "}),
        *(
            (f"a minimum in {label}", {"opensAt": WHEN, "minSeconds": text})
            for label, text in OTHER_DIGITS
        ),
        ("a minimum that is null", {"opensAt": WHEN, "minSeconds": None}),
        ("no start", {"minSeconds": 1}),
        ("past the last year", {"opensAt": WHEN, "minSeconds": 10**12}),
        ("no window", None),
        ("a window that is text", "x"),
    ):
        record = {"credentialSubject": {"challengeWindow": window}}
        case(
            f"window closes: {name}",
            {"fn": "pacing.prereg.windowClosesAt", "registration": record},
            lambda: {"closesAt": time_text(p.window_closes_at(record))},
        )

    for name, record, results in (
        ("plain", reg, {"bio": 1}),
        ("no subject", {}, {}),
        ("results that are text", reg, "x"),
    ):
        case(
            f"publish: {name}",
            {
                "fn": "pacing.prereg.publishResults",
                "operator": OPERATOR.did,
                "registration": record,
                "results": results,
                "validFrom": WHEN,
                "id": ID,
            },
            lambda: bare(p.publish_results(OPERATOR, registration=record, results=results)),
        )


def signed_head(log: transparency.TransparencyLog, second: float) -> dict:
    head = {
        "@context": [_common.VC_CONTEXT_V2, _common.VOUCH_CONTEXT_V1],
        "type": ["VerifiableCredential", "SignedTreeHead"],
        "id": f"urn:uuid:{uuid.UUID(int=700 + log.size)}",
        "issuer": LOG.did,
        "validFrom": moment(second),
        "credentialSubject": {
            "logId": "log-1",
            "treeSize": log.size,
            "rootHash": log.root_multibase(),
        },
    }
    head["proof"] = data_integrity.build_proof(
        head, LOG._raw_priv, LOG.verification_method_id(), created=SIGNED_AT
    )
    return head


def decide(name: str, reg, permit, **extra) -> None:
    given = {
        "submittedConfiguration": CONFIG,
        "operatorPublicKey": OPERATOR.jwk,
        "now": moment(extra.pop("at", 500)),
        "allowAssertedOrdering": True,
        **extra,
    }
    given = {k: v for k, v in given.items() if v != "<gone>"}
    request = {
        "fn": "pacing.prereg.decideAdmission",
        "registration": reg,
        "execution": permit,
        **given,
    }

    def run():
        log = given.get("log")
        if log is not None:
            log = o.TrustedLog(public_key=log["publicKey"], log_id=log["logId"], head=log["head"])
        seen = given.get("firstSeen")
        options = {}
        if "minWindowSeconds" in given:
            options["min_window_seconds"] = given["minWindowSeconds"]
        made = p.decide_admission(
            permit,
            reg,
            given["submittedConfiguration"],
            given["operatorPublicKey"],
            objections=given.get("objections"),
            objection_public_keys=given.get("objectionPublicKeys"),
            now=_common.parse_iso(given["now"]),
            superseded_by=given.get("supersededBy"),
            log=log,
            registration_evidence=given.get("registrationEvidence"),
            first_seen=None if seen is None else _common.parse_iso(seen),
            allow_asserted_ordering=given.get("allowAssertedOrdering", False),
            **options,
        )
        return {
            "admitted": made.admitted,
            "reason": made.reason,
            "ordering": made.ordering,
            "windowOpensAt": time_text(made.window_opens_at),
            "windowClosesAt": time_text(made.window_closes_at),
        }

    case(f"decide: {name}", request, run)


def _decisions() -> None:
    reg = registration()
    permit = execution(reg)
    decide("admitted", reg, permit)
    decide("the window is open", reg, permit, at=99.999999)
    decide("the moment it closes", reg, permit, at=100)
    decide("another key", reg, permit, operatorPublicKey=AUTHORITY.jwk)
    decide("no key", reg, permit, operatorPublicKey=None)
    decide("an execution that is not one", reg, reg)
    decide("a registration that is text", "x", permit)
    decide("another registration", reg, execution(reg, registration="uOther"))
    decide("another executor", reg, execution(reg, operator=AUTHORITY.did))
    decide(
        "a registration naming another operator",
        registration(operator="did:web:x.example"),
        execution(registration(operator="did:web:x.example"), operator="did:web:x.example"),
    )
    decide("superseded", reg, permit, supersededBy="uNew")
    decide("superseded by nothing", reg, permit, supersededBy="")
    for name, change in (
        ("another configuration", {"configuration": {"model": "m-2"}}),
        ("no configuration", {"configuration": "<gone>"}),
        ("a plan changed", {"evaluationPlan": {"evaluations": ["bio"]}}),
        ("no plan", {"evaluationPlan": "<gone>"}),
        ("another algorithm", {"configurationDigest": {"algorithm": "md5", "digest": "u"}}),
        ("a digest block that is text", {"configurationDigest": "x"}),
        ("no plan digest", {"evaluationPlanDigest": "<gone>"}),
        ("no window", {"challengeWindow": "<gone>"}),
        ("a window that is text", {"challengeWindow": "x"}),
        ("a window of zero", {"challengeWindow": {"minSeconds": 0, "opensAt": WHEN}}),
        ("a window that is true", {"challengeWindow": {"minSeconds": True, "opensAt": WHEN}}),
        ("a window with a fraction", {"challengeWindow": {"minSeconds": 1.5, "opensAt": WHEN}}),
        ("a start that is not a time", {"challengeWindow": {"minSeconds": 1, "opensAt": "x"}}),
        (
            "a start later than the proof",
            {"challengeWindow": {"minSeconds": 100, "opensAt": moment(450)}},
        ),
        (
            "a window past the last year",
            {"challengeWindow": {"minSeconds": 10**12, "opensAt": WHEN}},
        ),
    ):
        changed = registration(**change)
        decide(name, changed, execution(changed))
    decide("another workload", reg, permit, submittedConfiguration={"model": "m-2"})
    decide("an empty workload", reg, permit, submittedConfiguration={})
    decide(
        "an execution naming another configuration",
        reg,
        execution(reg, configurationDigest={"digest": "uOther"}),
    )
    decide("an execution with a text block", reg, execution(reg, configurationDigest="x"))
    decide("an execution naming another plan", reg, execution(reg, evaluationPlanDigest=None))
    decide("a longer window of the scheduler", reg, permit, minWindowSeconds=600)
    decide("a shorter window of the scheduler", reg, permit, minWindowSeconds=1)
    decide("a negative window of the scheduler", reg, permit, minWindowSeconds=-1)
    decide("a scheduler window that is true", reg, permit, minWindowSeconds=True)
    decide("a scheduler window with a fraction", reg, permit, minWindowSeconds=1.5)
    decide("no ordering", reg, permit, allowAssertedOrdering="<gone>")
    decide("first seen late", reg, permit, firstSeen=moment(450.5))
    decide("first seen early", reg, permit, firstSeen=moment(-10))
    decide("a claimed index that is text", reg, execution(reg, registrationLogIndex="0"))
    decide("a claimed index that is true", reg, execution(reg, registrationLogIndex=True))

    log = transparency.TransparencyLog([o._leaf(reg)])
    head = signed_head(log, 50)
    trusted = {"publicKey": LOG.jwk, "logId": "log-1", "head": head}
    evidence = o.log_evidence(log, 0, head)
    proven = {"log": trusted, "registrationEvidence": evidence}
    decide("proven", reg, permit, **proven)
    decide("proven, window open", reg, permit, at=149, **proven)
    decide("proven, first seen later", reg, permit, firstSeen=moment(200), **proven)
    decide("proven, the claimed index", reg, execution(reg, registrationLogIndex=0), **proven)
    decide("proven, another index", reg, execution(reg, registrationLogIndex=1), **proven)
    decide("proven, a negative index", reg, execution(reg, registrationLogIndex=-1), **proven)
    decide("no evidence", reg, permit, log=trusted)
    decide("no head", reg, permit, log=dict(trusted, head=None))

    good = objection(reg)
    against = {"objectionPublicKeys": KEYS}
    decide("an objection", reg, permit, objections=[good], **against)
    decide("an objection before the window closes", reg, permit, at=1, objections=[good])
    decide("no key for the objector", reg, permit, objections=[good])
    for name, items in (
        ("from someone else", [objection(reg, signer=OPERATOR)]),
        ("about another registration", [objection(reg, id="uOther")]),
        ("naming someone else", [objection(reg, signer=OPERATOR, objector=AUTHORITY.did)]),
        ("that is not an object", ["x", 3, None]),
        ("with no subject", [{}]),
        ("with a subject that is text", [{"credentialSubject": "x"}]),
        ("with an objector that is a list", [{"credentialSubject": {"objector": []}}]),
        ("a bad one and then a good one", [{}, good]),
    ):
        decide(f"an objection {name}", reg, permit, objections=items, **against)
    for name, authorities in (
        ("none", None),
        ("text", "abc"),
        ("an object", {AUTHORITY.did: 1}),
        ("a number", 3),
        ("a list of lists", [[1]]),
    ):
        changed = registration(
            challengeWindow={
                "minSeconds": 100,
                "opensAt": WHEN,
                "objectionAuthorities": authorities,
            }
        )
        decide(
            f"authorities that are {name}",
            changed,
            execution(changed),
            objections=[objection(changed)],
            **against,
        )


def _results() -> None:
    reg = registration()

    def published(record=reg, signer=OPERATOR, **change) -> dict:
        subject = {
            "id": "step-1",
            "operator": OPERATOR.did,
            "registration": _common.content_digest_of(record),
            "evaluationPlanDigest": record["credentialSubject"].get("evaluationPlanDigest"),
            "results": {"bio": 1, "cyber": 2, "3": 1, "True": 1, "1.5": 1, "None": 1},
        }
        subject.update(change)
        return _sign(signer, p.RESULTS_TYPE, subject, 4)

    wide = registration(evaluationPlan={"evaluations": "ab"})
    plans = [
        ("all reported", published(), reg),
        ("one added and two left out", published(results={"bio": 1, "x": 2}), reg),
        ("nothing reported", published(results=None), reg),
        ("results that are a list", published(results=[1]), reg),
        ("another key", published(signer=AUTHORITY), reg),
        ("a registration that is not one", published(), published()),
        ("another registration", published(registration="uOther"), reg),
        ("another plan", published(evaluationPlanDigest={"digest": "u"}), reg),
        ("a plan digest that is text", published(evaluationPlanDigest="x"), reg),
    ]
    for name, evaluations in (
        ("letters", "ab"),
        ("names of an object", {"a": 1}),
        ("a number", 3),
        ("lists", [["a", 1.0], {"b": False}]),
    ):
        wide = registration(
            evaluationPlan={"evaluations": evaluations},
            evaluationPlanDigest={
                "algorithm": "sha-256-jcs",
                "digest": _common.digest_of({"evaluations": evaluations}),
            },
        )
        plans.append((f"a plan of {name}", published(wide, results={"a": 1}), wide))
    for name, results, record in plans:
        case(
            f"results: {name}",
            {
                "fn": "pacing.prereg.checkResults",
                "results": results,
                "registration": record,
                "operatorPublicKey": OPERATOR.jwk,
            },
            lambda: {"divergences": p.check_results(results, record, OPERATOR.jwk)},
        )


def build() -> str:
    CASES.clear()
    _digests()
    _builders()
    _decisions()
    _results()
    return json.dumps({"cases": CASES}, indent=1) + "\n"


def main() -> int:
    text = build()
    if "--check" in sys.argv[1:]:
        if OUT.read_text() != text:
            print(f"{OUT} is out of date. Run {__file__}")
            return 1
        return 0
    OUT.write_text(text)
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
