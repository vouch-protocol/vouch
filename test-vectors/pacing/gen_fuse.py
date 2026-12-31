#!/usr/bin/env python3
"""
Generate the vectors of ``pacing.fuse`` from Python, the reference.

Each case is one request of the core and the answer Python gives for the same
input, or ``"error": true`` where Python raises. The keys are test material.

Run:

    PYTHONPATH=. python test-vectors/pacing/gen_fuse.py          # write
    PYTHONPATH=. python test-vectors/pacing/gen_fuse.py --check  # compare
"""

import json
import sys
from pathlib import Path

from generate import OTHER_DIGITS, _Signer, _sign

from vouch.profiles.pacing import _common, fuse

OUT = Path(__file__).resolve().parent / "fuse.json"
AT = "2026-01-01T00:00:00Z"

OPERATOR = _Signer("did:web:operator.example", 61)
STRANGER = _Signer("did:web:stranger.example", 62)
ROOT = "uLogRoot"
REGISTRATION = "uRegistration"
SEED = fuse.derive_seed(ROOT, REGISTRATION)
SMALL = {"baseSteps": 10, "stepsPerUnit": 4.0, "maxSteps": 200}
NAMES = {
    "parameters": "parameters",
    "expectedIncrement": "expected_increment",
    "maxCheckpointInterval": "max_checkpoint_interval",
}

CASES = []
NUMBER = [200]


def _next() -> int:
    NUMBER[0] += 1
    return NUMBER[0]


def case(name, fn, request, run):
    """One request and what Python answers for it."""
    entry = {"name": name, "request": {"fn": f"pacing.fuse.{fn}", **request}}
    try:
        entry["answer"] = run()
    except Exception:
        entry["error"] = True
    CASES.append(entry)


def steps(name, increment, **extra):
    case(
        name,
        "requiredSteps",
        {"increment": increment, **extra},
        lambda: {"steps": fuse.required_steps(increment, extra.get("parameters"))},
    )


def chain(steps_, interval):
    return fuse.CheckpointedHashChain(interval).evaluate(SEED, steps_)


def evaluate(name, steps_, **extra):
    case(
        name,
        "evaluate",
        {"seed": _common.mb64(SEED), "steps": steps_, **extra},
        lambda: {"proof": chain(steps_, extra.get("checkpointInterval", 1000))},
    )


def verify(name, steps_, proof):
    case(
        name,
        "verify",
        {"seed": _common.mb64(SEED), "steps": steps_, "proof": proof},
        lambda: {"valid": fuse.DEFAULT_FUNCTION.verify(SEED, steps_, proof)},
    )


def advancement(name, increment, reference, measurement, **extra):
    request = {
        "operator": OPERATOR.did,
        "stepId": "advance-1",
        "increment": increment,
        "referencePoint": reference,
        "measurement": measurement,
        "logRoot": ROOT,
        "registrationDigest": REGISTRATION,
        **extra,
    }

    def run():
        kwargs = {}
        if "parameters" in extra:
            kwargs["parameters"] = extra["parameters"]
        if "checkpointInterval" in extra:
            kwargs["function"] = fuse.CheckpointedHashChain(extra["checkpointInterval"])
        if "deploymentClass" in extra:
            kwargs["deployment_class"] = extra["deploymentClass"]
        record = fuse.advancement_credential(
            OPERATOR,
            step_id="advance-1",
            increment=increment,
            reference_point=reference,
            measurement=measurement,
            log_root=ROOT,
            registration_digest=REGISTRATION,
            **kwargs,
        )
        record.pop("proof")
        record["id"] = request["id"] = f"urn:test:{_next()}"
        record["validFrom"] = AT
        return {"credential": record}

    request["validFrom"] = AT
    case(name, "advancementCredential", request, run)
    if "id" in request:
        CASES[-1]["request"]["id"] = request["id"]


def signed(subject):
    return _sign(OPERATOR, fuse.ADVANCEMENT_TYPE, subject, _next())


def check(name, credential, key=None, log_root=ROOT, **extra):
    request = {
        "credential": credential,
        "operatorPublicKey": OPERATOR.jwk if key is None else key,
        "logRoot": log_root,
        "registrationDigest": REGISTRATION,
        **extra,
    }

    def run():
        kwargs = {NAMES[k]: v for k, v in extra.items()}
        reasons = fuse.check_advancement(
            credential,
            request["operatorPublicKey"],
            log_root=log_root,
            registration_digest=REGISTRATION,
            **kwargs,
        )
        return {"reasons": reasons}

    case(name, "checkAdvancement", request, run)


def unlock(name, done, stages):
    case(
        name,
        "stageUnlock",
        {"cumulativeSteps": done, "stages": stages},
        lambda: {"unlocked": fuse.stage_unlock(done, stages)},
    )


def _steps():
    for name, increment in (
        ("no increment", 0),
        ("a small increment", 1),
        ("four units", 4),
        ("a fraction", 0.37),
        ("a large increment", 1234.5678),
        ("the ceiling", 1e9),
        ("a negative increment", -5),
        ("an increment that is text", " 2_0.5 "),
        ("an increment that is true", True),
        ("an increment of nan", "nan"),
        ("an increment of infinity", "inf"),
        ("an increment that is not a number", "much"),
        ("an increment that is null", None),
        ("a power too large", 1e300),
        # The system's power is a digit off here, which moves the whole number.
        ("a power that must be exact, one step fewer", 2.8746855762003687),
        ("a power that must be exact, one step more", 1.5682946308765435),
    ):
        steps(name, increment)
    for label, text in OTHER_DIGITS:
        steps(f"an increment in {label}", text)
        steps(f"a base in {label}", 1, parameters={"baseSteps": text})
    steps("smaller parameters", 9, parameters=SMALL)
    steps(
        "parameters as text",
        3,
        parameters={"baseSteps": "7", "stepsPerUnit": "2.5", "exponent": "2"},
    )
    steps("a power of one half", 2, parameters={"exponent": 0.5, "stepsPerUnit": 1000000})
    steps("an exponent of zero", 0, parameters={"exponent": 0})
    steps("float parameters", 2, parameters={"baseSteps": 1.9, "maxSteps": 5000.9})
    steps("a ceiling below the base", 1, parameters={"baseSteps": 10, "maxSteps": 9})
    steps("a negative rate", 1, parameters={"stepsPerUnit": -1})
    steps("a negative exponent", 1, parameters={"exponent": -1})
    steps("a base that is null", 1, parameters={"baseSteps": None})
    steps("an extra parameter", 1, parameters={"note": "x"})
    steps("empty parameters", 1, parameters={})


def _chains():
    case(
        "a seed",
        "deriveSeed",
        {"logRoot": ROOT, "registrationDigest": REGISTRATION},
        lambda: {"seed": _common.mb64(SEED)},
    )
    for name, root, registration in (("no log root", "", "r"), ("no registration", "r", "")):
        case(
            name,
            "deriveSeed",
            {"logRoot": root, "registrationDigest": registration},
            lambda a=root, b=registration: {"seed": _common.mb64(fuse.derive_seed(a, b))},
        )
    evaluate("no steps", 0)
    evaluate("one step", 1)
    evaluate("short of one checkpoint", 25)
    evaluate("with checkpoints", 25, checkpointInterval=10)
    evaluate("ending on a checkpoint", 30, checkpointInterval=10)
    evaluate("an interval of zero", 3, checkpointInterval=0)
    evaluate("negative steps", -1)

    good = chain(25, 10)
    verify("a good chain", 25, good)
    verify("no steps", 0, chain(0, 1000))
    verify("negative steps", -1, good)
    verify("another step count", 26, good)
    first = good["checkpoints"][0]
    for name, change in (
        ("another function", {"function": "other"}),
        ("a step count as text", {"steps": "25"}),
        ("a step count as a float", {"steps": 25.5}),
        ("a step count that is null", {"steps": None}),
        ("an interval of zero", {"checkpointInterval": 0}),
        ("an interval that is null", {"checkpointInterval": None}),
        ("another interval", {"checkpointInterval": 11}),
        ("a checkpoint missing", {"checkpoints": [first]}),
        ("checkpoints swapped", {"checkpoints": good["checkpoints"][::-1]}),
        ("a checkpoint that is a number", {"checkpoints": [1, 2]}),
        (
            "a checkpoint with letters that are skipped",
            {"checkpoints": [first[:5] + "!. " + first[5:], good["checkpoints"][1]]},
        ),
        (
            "a checkpoint with padding after it",
            {"checkpoints": [first + "=", good["checkpoints"][1]]},
        ),
        ("an output that is not multibase", {"output": good["output"][1:]}),
        ("an output cut short", {"output": good["output"][:-1]}),
        ("an output outside ASCII", {"output": good["output"] + "é"}),
        ("checkpoints that are text", {"checkpoints": "ab"}),
        ("no output", {"output": None}),
    ):
        verify(name, 25, {**good, **change})
    verify("a proof that is text", 25, "proof")
    verify("an empty proof", 25, {})


def _advancements():
    advancement("a step of two units", 2.0, 10.0, 12.0, parameters=SMALL, checkpointInterval=8)
    advancement("default parameters", 0, 1, 1)
    advancement("a deployment class", 1, 0, 1, parameters=SMALL, deploymentClass="public")
    advancement("bad parameters", 1, 0, 1, parameters={"exponent": -1})
    advancement("a measurement of infinity", 0, 0, "inf", parameters=SMALL)

    parameters = {**fuse.DEFAULT_PARAMETERS, **SMALL}
    needed = fuse.required_steps(2.0, parameters)
    honest = {
        "id": "advance-1",
        "operator": OPERATOR.did,
        "referencePoint": 10.0,
        "measurement": 12.0,
        "increment": 2.0,
        "delayParameters": parameters,
        "requiredSteps": needed,
        "logRoot": ROOT,
        "registrationDigest": REGISTRATION,
        "delayProof": chain(needed, 8),
    }

    def changed(**members):
        subject = {**honest, **members}
        return signed({k: v for k, v in subject.items() if v != "drop"})

    good = changed()
    check("a good step", good, parameters=SMALL)
    check("other parameters expected", good)
    check("another log root", good, log_root="uOther", parameters=SMALL)
    check("the increment expected", good, parameters=SMALL, expectedIncrement=2)
    check("another increment expected", good, parameters=SMALL, expectedIncrement=3)
    check("an expected increment that is text", good, parameters=SMALL, expectedIncrement="2")
    check("another key", good, key=STRANGER.jwk, parameters=SMALL)
    check("a changed record", {**good, "issuer": "x"}, parameters=SMALL)
    check("an increment that does not add up", changed(measurement=13.0), parameters=SMALL)
    check("an increment that is text", changed(increment="2"), parameters=SMALL)
    check("no measurement", changed(measurement="drop"), parameters=SMALL)
    check("parameters that are a list", changed(delayParameters=[1]), parameters=SMALL)
    check("a parameter missing", changed(delayParameters=SMALL), parameters=SMALL)
    check("a committed parameter that is text", good, parameters={**SMALL, "maxSteps": "200"})
    check("a committed parameter that is bad", good, parameters={**SMALL, "exponent": "x"})
    check("an extra committed parameter", good, parameters={**SMALL, "note": 1})
    check("too few steps", changed(requiredSteps=needed - 1), parameters=SMALL)
    check("steps as a float", changed(requiredSteps=float(needed) + 0.5), parameters=SMALL)
    check("steps over the ceiling", changed(requiredSteps=201), parameters=SMALL)
    check("more steps than the proof has", changed(requiredSteps=needed + 1), parameters=SMALL)
    check("no proof", changed(delayProof="drop"), parameters=SMALL)
    check("a proof that is a list", changed(delayProof=[1]), parameters=SMALL)
    check("a proof with no interval", changed(delayProof={"function": "x"}), parameters=SMALL)
    check(
        "a proof step count that is text",
        changed(delayProof={**honest["delayProof"], "steps": "x"}),
        parameters=SMALL,
    )
    check("an interval too long", good, parameters=SMALL, maxCheckpointInterval=7)
    check("an interval just allowed", good, parameters=SMALL, maxCheckpointInterval=8)
    check("a limit that is text", good, parameters=SMALL, maxCheckpointInterval="8")
    check(
        "an interval that is a float",
        changed(delayProof={**honest["delayProof"], "checkpointInterval": 8.5}),
        parameters=SMALL,
    )
    check("not a record", "text", parameters=SMALL)


def _stages():
    stages = [
        {"class": "internal", "steps": 0},
        {"class": "partners", "steps": 100},
        {"class": "public", "steps": 1000},
        {"class": 5, "steps": 1},
        {"class": "flag", "steps": True},
        {"class": "float", "steps": 1.0},
        {"class": "none"},
    ]
    unlock("some stages", 100, stages)
    unlock("a float total", 999.5, stages)
    unlock("no steps done", 0, stages)
    unlock("a total that is text", "9", stages)
    unlock("a stage that is not an object", 5, ["x"])
    unlock("no stages", 5, [])


def build() -> str:
    CASES.clear()
    NUMBER[0] = 200
    _steps()
    _chains()
    _advancements()
    _stages()
    return json.dumps({"cases": CASES}, indent=1, sort_keys=True) + "\n"


def main() -> int:
    text = build()
    if "--check" in sys.argv:
        if OUT.read_text() != text:
            print(f"{OUT} is out of date")
            return 1
        return 0
    OUT.write_text(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
