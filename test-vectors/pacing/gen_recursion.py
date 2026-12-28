#!/usr/bin/env python3
"""
Generate the vectors of ``pacing.recursion`` from Python, the reference.

Each case is one request of the core and the answer Python gives for the same
input, or ``"error": true`` where Python raises. The keys are test material.

Run:

    PYTHONPATH=. python test-vectors/pacing/gen_recursion.py          # write
    PYTHONPATH=. python test-vectors/pacing/gen_recursion.py --check  # compare
"""

import json
import sys
from pathlib import Path

from generate import OTHER_DIGITS, _Signer, _sign

from vouch.profiles.pacing import _common, recursion

OUT = Path(__file__).resolve().parent / "recursion.json"
AT = "2026-01-01T00:00:00Z"

OPERATOR = _Signer("did:web:operator.example", 51)
AGENT = _Signer("did:web:agent.example", 52)
PERSON = _Signer("did:web:person.example", 53)

A = "uArtifactA"
B = "uArtifactB"
C = "uArtifactC"
D = "uArtifactD"

CASES = []
NUMBER = [100]


def _next() -> int:
    NUMBER[0] += 1
    return NUMBER[0]


def case(name, fn, request, run):
    """One request and what Python answers for it."""
    entry = {"name": name, "request": {"fn": f"pacing.recursion.{fn}", **request}}
    try:
        entry["answer"] = run()
    except Exception:
        entry["error"] = True
    CASES.append(entry)


def built(name, fn, signer, request, make):
    """A builder: Python's record with a fixed id and time and no proof."""

    def run():
        record = make(signer)
        record.pop("proof")
        number = _next()
        record["id"] = request["id"] = f"urn:test:{number}"
        record["validFrom"] = request["validFrom"] = AT
        return {"credential": record}

    request = dict(request)
    case(name, fn, request, run)
    CASES[-1]["request"].setdefault("validFrom", AT)
    CASES[-1]["request"].update({k: request[k] for k in ("id", "validFrom") if k in request})


def authorship(signer, artifact, **extra):
    subject = {
        "id": artifact,
        "author": signer.did,
        "authorClass": "autonomous",
        "custodyClass": "software-held",
        "artifactClass": "source",
        **extra,
    }
    return _record(signer, recursion.AUTHORSHIP_TYPE, subject, "authorship")


def review(signer, artifact, **extra):
    subject = {
        "id": artifact,
        "reviewer": signer.did,
        "custodyClass": "human-presence-authenticator",
        **extra,
    }
    return _record(signer, recursion.REVIEW_TYPE, subject, "review")


def _record(signer, kind, subject, add):
    return {
        "add": add,
        "credential": _sign(signer, kind, subject, _next()),
        "publicKey": signer.jwk,
    }


def graph_of(records):
    graph = recursion.AuthorshipGraph()
    admitted = []
    for record in records:
        add = graph.add_authorship if record["add"] == "authorship" else graph.add_review
        admitted.append(add(record["credential"], record.get("publicKey")))
    return graph, admitted


def _distance(value):
    return None if value == recursion.UNBOUNDED else int(value)


def distances(name, records, artifacts):
    def run():
        graph, admitted = graph_of(records)
        return {
            "admitted": admitted,
            "reasons": graph.reasons,
            "distances": {k: _distance(v) for k, v in graph.distances(artifacts).items()},
            "reviewed": {a: graph.has_human_review(a) for a in artifacts},
            "maxHumanDistance": _distance(recursion.max_human_distance(graph, artifacts)),
        }

    case(name, "distances", {"graph": records, "artifacts": artifacts}, run)


def step(name, records, inputs, bound, **extra):
    request = {
        "operator": OPERATOR.did,
        "stepId": "step-1",
        "inputs": inputs,
        "graph": records,
        "bound": bound,
    }
    names = {"classBounds": "class_bounds", "policyReference": "policy_reference"}
    request.update(extra)

    def make(signer):
        return recursion.step_credential(
            signer,
            step_id=request["stepId"],
            inputs=inputs,
            graph=graph_of(records)[0],
            bound=bound,
            **{names[k]: v for k, v in extra.items()},
        )

    built(name, "stepCredential", OPERATOR, request, make)


def signed_step(subject):
    return _sign(OPERATOR, recursion.STEP_TYPE, subject, _next())


def check(name, credential, records, key=None, **extra):
    request = {
        "step": credential,
        "operatorPublicKey": OPERATOR.jwk if key is None else key,
        "graph": records,
        **extra,
    }

    def run():
        kwargs = {}
        if "bound" in extra:
            kwargs["bound"] = extra["bound"]
        if "classBounds" in extra:
            kwargs["class_bounds"] = extra["classBounds"]
        graph, _ = graph_of(records)
        reasons = recursion.check_step(credential, request["operatorPublicKey"], graph, **kwargs)
        return {"reasons": reasons}

    case(name, "checkStep", request, run)


def _builders():
    for name, request in (
        ("an agent's source", {"artifactDigest": A, "authorClass": "autonomous"}),
        (
            "everything given",
            {
                "artifactDigest": A,
                "authorClass": "autonomous",
                "custodyClass": "hardware-service",
                "authorizedBy": B,
                "derivedFrom": [C, D],
                "artifactClass": "weights",
            },
        ),
        (
            "a person with an authenticator",
            {
                "artifactDigest": A,
                "authorClass": "human",
                "custodyClass": "human-presence-authenticator",
            },
        ),
        (
            "empty parents are left out",
            {
                "artifactDigest": A,
                "authorClass": "autonomous",
                "derivedFrom": [],
                "authorizedBy": "",
            },
        ),
        (
            "a parent list given as text",
            {"artifactDigest": A, "authorClass": "autonomous", "derivedFrom": "ab"},
        ),
        ("a person without an authenticator", {"artifactDigest": A, "authorClass": "human"}),
        ("an unknown author class", {"artifactDigest": A, "authorClass": "robot"}),
        ("no artifact", {"artifactDigest": "", "authorClass": "autonomous"}),
        ("an artifact that is a number", {"artifactDigest": 5, "authorClass": "autonomous"}),
    ):
        names = {
            "artifactDigest": "artifact_digest",
            "authorClass": "author_class",
            "custodyClass": "custody_class",
            "authorizedBy": "authorized_by",
            "derivedFrom": "derived_from",
            "artifactClass": "artifact_class",
        }
        built(
            name,
            "authorshipCredential",
            AGENT,
            {"author": AGENT.did, **request},
            lambda s, r=request, names=names: recursion.authorship_credential(
                s, **{names[k]: v for k, v in r.items()}
            ),
        )
    for name, request in (
        ("a review", {"artifactDigest": A}),
        ("a review with a statement", {"artifactDigest": A, "statement": "read it all"}),
        ("a review with no authenticator", {"artifactDigest": A, "custodyClass": "software-held"}),
        ("a review of nothing", {"artifactDigest": ""}),
    ):
        names = {"artifactDigest": "artifact_digest", "custodyClass": "custody_class"}
        built(
            name,
            "humanReview",
            PERSON,
            {"reviewer": PERSON.did, **request},
            lambda s, r=request, names=names: recursion.human_review(
                s, **{names.get(k, k): v for k, v in r.items()}
            ),
        )


def _graphs():
    root = authorship(AGENT, A)
    child = authorship(AGENT, B, derivedFrom=[A])
    grandchild = authorship(AGENT, C, authorizedBy=B, artifactClass="weights")
    seen = review(PERSON, A)
    chain = [root, child, grandchild, seen]
    written = authorship(
        PERSON, A, authorClass="human", custodyClass="human-presence-authenticator"
    )
    loop = [authorship(AGENT, A, derivedFrom=[B]), authorship(AGENT, B, derivedFrom=[A])]

    forged = json.loads(json.dumps(seen))
    forged["credential"]["credentialSubject"]["id"] = B
    wrong_key = dict(root, publicKey=PERSON.jwk)
    no_key = {"add": "authorship", "credential": root["credential"]}
    another_author = authorship(AGENT, D, author=PERSON.did)
    another_reviewer = review(PERSON, D, reviewer=AGENT.did)
    nameless = authorship(AGENT, "")
    wrong_type = dict(root, add="review")

    distances("a chain back to a review", chain, [A, B, C, D])
    distances("the same artifact twice", chain, [C, C])
    distances("no artifacts", chain, [])
    distances("written by a person", [written, child], [A, B])
    distances("records that lead back to themselves", loop, [A, B])
    distances(
        "records that are refused",
        [forged, wrong_key, no_key, another_author, another_reviewer, nameless, wrong_type],
        [A, D],
    )
    distances(
        "a parent that is not text",
        [authorship(AGENT, B, derivedFrom=[7, None, True]), review(PERSON, "7")],
        [B],
    )
    distances("a later record replaces an earlier one", [written, authorship(AGENT, A)], [A])
    distances(
        "a software review does not count",
        [root, review(PERSON, A, custodyClass="software-held")],
        [A],
    )
    distances("a custody class that is a list", [root, review(PERSON, A, custodyClass=["x"])], [A])
    distances(
        "a record with no subject",
        [_record(AGENT, recursion.AUTHORSHIP_TYPE, "text", "authorship")],
        [A],
    )

    step("a step over a chain", chain, [C, B], 3)
    step("a step with an input nobody reviewed", chain, [B, D, B], 3)
    step(
        "a step with class bounds",
        chain,
        [C],
        3,
        classBounds={"weights": 1},
        policyReference="policy-1",
    )
    step("a bound that is a float", chain, [A], 2.9)
    step("a bound that is text", chain, [A], " 1_0 ")
    for label, text in OTHER_DIGITS:
        step(f"a bound in {label}", chain, [A], text)
    step("a bound that is not a number", chain, [A], "two")
    step("a bound that is null", chain, [A], None)
    step("a step with no inputs", chain, [], 3)

    honest = {
        "id": "step-1",
        "operator": OPERATOR.did,
        "inputs": [A, B, C],
        "humanDistanceWitness": {A: 1, B: 2, C: 3},
        "maxHumanDistance": 3,
        "declaredBound": 3,
        "finiteInputCount": 3,
    }

    def changed(**members):
        subject = {**honest, **members}
        return signed_step({k: v for k, v in subject.items() if v != "drop"})

    good = changed()
    check("a step within the bound", good, chain)
    check("a tighter bound", good, chain, bound=2)
    check("a looser bound", changed(declaredBound=1), chain, bound=9)
    check("a bound of zero", good, chain, bound=0)
    check("a class bound of the caller", good, chain, classBounds={"weights": 2})
    check("a class bound that is a float", good, chain, classBounds={"weights": 2.5})
    check("a class bound that is text", good, chain, classBounds={"weights": "2"})
    check("a bad class bound nothing uses", good, chain, classBounds={"other": "x"})
    check("the record's class bounds", changed(classBounds={"weights": "2"}), chain)
    check(
        "an empty set of the caller's class bounds",
        changed(classBounds={"weights": 1}),
        chain,
        classBounds={},
    )
    check("a record class bound that is bad", changed(classBounds={"other": None}), chain)
    check("record class bounds that are a list", changed(classBounds=[1]), chain)
    check("a witness that is wrong", changed(humanDistanceWitness={A: 2, B: 2}), chain)
    check(
        "a witness of true and floats",
        changed(humanDistanceWitness={A: True, B: 2.0, C: "3"}),
        chain,
    )
    check("no witness", changed(humanDistanceWitness="drop"), chain)
    check("a witness that is a list", changed(humanDistanceWitness=[1]), chain)
    check("an input with no path", changed(inputs=[D], humanDistanceWitness={D: None}), chain)
    check("an input that is a number", changed(inputs=[7], humanDistanceWitness={"7": None}), chain)
    check("no inputs", changed(inputs=[]), chain)
    check("inputs that are text", changed(inputs=A), chain)
    check("no declared bound", changed(declaredBound="drop"), chain)
    check("a declared bound that is null", changed(declaredBound=None), chain)
    check(
        "a declared bound that is null, with the caller's",
        changed(declaredBound=None),
        chain,
        bound=3,
    )
    check("refused records add their reasons", good, chain + [forged])
    check("another key", good, chain, key=AGENT.jwk)
    check("a changed step", {**good, "issuer": AGENT.did}, chain)
    check("not a step", seen["credential"], chain)
    check("a step that is text", "step", chain)


def build() -> str:
    CASES.clear()
    NUMBER[0] = 100
    _builders()
    _graphs()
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
