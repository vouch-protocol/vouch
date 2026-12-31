#!/usr/bin/env python3
"""
Generate the shared red line vectors (``redline.json``).

Python is the reference. Each case is one ``pacing.redline.*`` request and
either the answer Python gives, or the words of its refusal. Builders are
compared without the proof, because the host signs.

Run:

    PYTHONPATH=. python test-vectors/pacing/gen_redline.py          # write
    PYTHONPATH=. python test-vectors/pacing/gen_redline.py --check  # compare
"""

# Each lambda below runs inside the loop turn that makes it.
# ruff: noqa: B023
import copy
import hashlib
import json
import sys
import uuid
from pathlib import Path

from generate import OTHER_DIGITS, SIGNED_AT, _Signer, _sign, _sign_large_float

from vouch.accountability import transparency
from vouch.crypto import data_integrity
from vouch.profiles.pacing import _common
from vouch.profiles.pacing import ordering as o
from vouch.profiles.pacing import redline as r

OUT = Path(__file__).resolve().parent / "redline.json"
WHEN = _common.iso(SIGNED_AT)
ID = f"urn:uuid:{uuid.UUID(int=900)}"

OPERATOR = _Signer("did:web:operator.example", 81)
SECOND = _Signer("did:web:operator.example", 82)
EVALUATOR = _Signer("did:web:evaluator.example", 83)
LOG = _Signer("did:web:log.example", 84)

CASES = []


def case(name: str, request: dict, run) -> None:
    """One request, and what Python answers or raises."""
    entry = {"name": name, "request": copy.deepcopy(request)}
    try:
        entry["answer"] = json.loads(json.dumps(run(), allow_nan=False))
    except _common.PacingError as exc:
        entry["error"] = str(exc)
    except (TypeError, ValueError, KeyError, AttributeError, OverflowError):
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


def blinding(label: str) -> str:
    return _common.mb64(hashlib.sha256(label.encode()).digest())


def threshold(label: str, **change) -> dict:
    made = {
        "name": label,
        "measurement": f"m-{label}",
        "comparison": ">=",
        "value": 0.5,
        "consequence": "halt",
    }
    made.update(change)
    return {k: v for k, v in made.items() if v != "<gone>"}


def thresholds_of(items) -> list:
    return [r.Threshold(**item) for item in items]


def policy_of(spec: dict) -> r.PolicyCommitment:
    return r.PolicyCommitment(
        thresholds=tuple(thresholds_of(spec["thresholds"])),
        blindings={k: _common.unmb64(v) for k, v in spec["blindings"].items()},
    )


THRESHOLDS = [threshold("cyber", value=3, comparison="<"), threshold("bio")]
THRESHOLDS.append(threshold("auto", comparison=">"))
POLICY = {
    "thresholds": THRESHOLDS,
    "blindings": {t["name"]: blinding(t["name"]) for t in THRESHOLDS},
}


def _thresholds() -> None:
    variants = [
        ("plain", threshold("a")),
        ("a whole value", threshold("a", value=3)),
        ("a value that is true", threshold("a", value=True)),
        ("a value that is text", threshold("a", value="2.5")),
        *((f"a value in {label}", threshold("a", value=text)) for label, text in OTHER_DIGITS),
        ("a value that is not a number", threshold("a", value="x")),
        ("no value", threshold("a", value=None)),
        ("no name", threshold("")),
        ("no measurement", threshold("a", measurement="")),
        ("an unknown comparison", threshold("a", comparison="==")),
        ("a consequence that is a number", threshold("a", consequence=4)),
    ]
    for name, item in variants:
        case(
            f"threshold: {name}",
            {"fn": "pacing.redline.threshold", "threshold": item},
            lambda: {"threshold": r.Threshold(**item).to_dict()},
        )
    for comparison in (">=", "<=", ">", "<"):
        for measured in (0.4, 0.5, 1, "0.6", None):
            item = threshold("a", comparison=comparison)
            case(
                f"crossed: {comparison} {measured!r}",
                {"fn": "pacing.redline.crossed", "threshold": item, "measured": measured},
                lambda: {"crossed": r.Threshold(**item).crossed(measured)},
            )
    for name, value in (
        ("plain", threshold("a")),
        ("numbers for text", threshold("a", name=7, consequence=None, value=" 2 ")),
        ("a list for text", threshold("a", measurement=[1, "b"], consequence=1.5)),
        ("an extra member", dict(threshold("a"), note="x")),
        ("no consequence", threshold("a", consequence="<gone>")),
        ("a value that is a list", threshold("a", value=[1])),
        ("an unknown comparison", threshold("a", comparison=3)),
        ("an empty name", threshold("")),
        ("a list", [1]),
        ("null", None),
    ):
        case(
            f"from dict: {name}",
            {"fn": "pacing.redline.thresholdFromDict", "value": value},
            lambda: {"threshold": r.threshold_from_dict(value).to_dict()},
        )


def _policies() -> None:
    def commit(items, blindings):
        made = r.commit_policy(
            thresholds_of(items), {k: _common.unmb64(v) for k, v in blindings.items()}
        )
        return {
            "policy": {
                "thresholds": items,
                "blindings": {k: _common.mb64(v) for k, v in made.blindings.items()},
            }
        }

    spare = dict(POLICY["blindings"], other="uAAAA")
    for name, items, blindings in (
        ("with every blinding", THRESHOLDS, POLICY["blindings"]),
        ("with one more", THRESHOLDS, spare),
        ("no thresholds", [], {}),
        ("the same name twice", [threshold("a"), threshold("a")], {}),
    ):
        case(
            f"commit: {name}",
            {"fn": "pacing.redline.commitPolicy", "thresholds": items, "blindings": blindings},
            lambda: commit(items, blindings),
        )

    def root(spec):
        made = policy_of(spec)
        return {
            "names": made.names,
            "leaves": [_common.mb64(leaf) for leaf in made.leaves()],
            "root": made.root,
            "cardinality": made.cardinality,
        }

    short = {"thresholds": [threshold("a")], "blindings": {"a": "uAAAA"}}
    missing = {"thresholds": [threshold("a")], "blindings": {}}
    plain = {"thresholds": [threshold("a")], "blindings": {"a": blinding("a")}}
    five = [threshold(n) for n in ("é", "z", "A", "a", "b")]
    many = {"thresholds": five, "blindings": {t["name"]: blinding(t["name"]) for t in five}}
    for name, spec in (
        ("three", POLICY),
        ("one", plain),
        ("five with names of every kind", many),
        ("a short blinding", short),
        ("a blinding missing", missing),
        ("a blinding that is not multibase", {**plain, "blindings": {"a": "x"}}),
    ):
        case(
            f"root: {name}",
            {"fn": "pacing.redline.policyRoot", "policy": spec},
            lambda: root(spec),
        )
    for name, spec, which in (
        ("the first", POLICY, "auto"),
        ("the last", POLICY, "cyber"),
        ("one of five", many, "é"),
        ("unknown", POLICY, "x"),
        ("a number", POLICY, 3),
    ):
        case(
            f"open: {name}",
            {"fn": "pacing.redline.openThreshold", "policy": spec, "name": which},
            lambda: {"reveal": r.open_threshold(policy_of(spec), which)},
        )

    for name, extra in (
        ("plain", {}),
        ("in the log", {"logIndex": 4}),
        ("replacing one", {"supersedes": "uOld", "supersedesIndex": 2, "logIndex": 5}),
        ("replacing nothing", {"supersedes": "", "supersedesIndex": 2}),
    ):
        case(
            f"publish: {name}",
            {
                "fn": "pacing.redline.publishPolicy",
                "operator": OPERATOR.did,
                "policy": POLICY,
                "validFrom": WHEN,
                "id": ID,
                **extra,
            },
            lambda: bare(
                r.publish_policy(
                    OPERATOR,
                    policy_of(POLICY),
                    log_index=extra.get("logIndex"),
                    supersedes=extra.get("supersedes"),
                    supersedes_index=extra.get("supersedesIndex"),
                )
            ),
        )
    for name, value, extra in (
        ("plain", 0.25, {}),
        ("a whole value", 3, {"logIndex": 0}),
        ("a value that is not a number", "x", {}),
    ):
        case(
            f"measurement: {name}",
            {
                "fn": "pacing.redline.measurementRecord",
                "evaluator": EVALUATOR.did,
                "measurement": "m-bio",
                "value": value,
                "subjectOfMeasurement": "model-1",
                "validFrom": WHEN,
                "id": ID,
                **extra,
            },
            lambda: bare(
                r.measurement_record(
                    EVALUATOR,
                    measurement="m-bio",
                    value=value,
                    subject_of_measurement="model-1",
                    log_index=extra.get("logIndex"),
                )
            ),
        )


def policy_credential(number: int, signer=OPERATOR, **change) -> dict:
    subject = {
        "id": f"uRoot{number}",
        "operator": signer.did,
        "root": f"uRoot{number}",
        "cardinality": 3,
    }
    subject.update(change)
    subject = {k: v for k, v in subject.items() if v != "<gone>"}
    return _sign(signer, r.POLICY_TYPE, subject, number)


def measured(number: int, **change) -> dict:
    subject = {"id": "model-1", "evaluator": EVALUATOR.did, "measurement": "m", "value": 1.0}
    subject.update(change)
    return _sign(EVALUATOR, r.MEASUREMENT_TYPE, subject, number)


def _openings() -> None:
    made = policy_of(POLICY)
    signed = policy_credential(1, root=made.root, id=made.root)
    good = r.open_threshold(made, "bio")
    other = r.open_threshold(made, "cyber")

    def reveal(**change):
        out = dict(good)
        out.update(change)
        return {k: v for k, v in out.items() if v != "<gone>"}

    variants = [
        ("good", good, signed),
        ("the other threshold", other, signed),
        ("another policy key", good, policy_credential(1, signer=SECOND)),
        ("not a policy", good, measured(2)),
        ("another count", reveal(treeSize=2), signed),
        ("a count that is a float", reveal(treeSize=3.0), signed),
        ("no threshold", reveal(threshold="<gone>"), signed),
        ("a path that is text", reveal(inclusionProof="u"), signed),
        ("an index that is text", reveal(index="0"), signed),
        ("an index that is true", reveal(index=True), signed),
        ("another index", reveal(index=0), signed),
        ("an index below zero", reveal(index=-1), signed),
        ("an index past the end", reveal(index=3), signed),
        ("another blinding", reveal(blinding=blinding("x")), signed),
        ("a short blinding", reveal(blinding="uAAAA"), signed),
        ("no blinding", reveal(blinding="<gone>"), signed),
        ("a step that is not multibase", reveal(inclusionProof=[1]), signed),
        ("a step that is short", reveal(inclusionProof=["uAA", "uAA"]), signed),
        ("a changed threshold", reveal(threshold=dict(good["threshold"], value=9)), signed),
        ("another root in the reveal", reveal(root="uOther"), signed),
        ("no root in the reveal", reveal(root="<gone>"), signed),
        ("a policy root that is not multibase", good, policy_credential(1, root=5)),
        ("a reveal that is a list", [1], signed),
    ]
    for name, one, credential in variants:
        case(
            f"verify open: {name}",
            {
                "fn": "pacing.redline.verifyOpen",
                "reveal": one,
                "policy": credential,
                "operatorPublicKey": OPERATOR.jwk,
            },
            lambda: {"reasons": r.verify_open(one, credential, OPERATOR.jwk)},
        )


def signed_head(log: transparency.TransparencyLog) -> dict:
    head = {
        "@context": [_common.VC_CONTEXT_V2, _common.VOUCH_CONTEXT_V1],
        "type": ["VerifiableCredential", "SignedTreeHead"],
        "id": f"urn:uuid:{uuid.UUID(int=700 + log.size)}",
        "issuer": LOG.did,
        "validFrom": WHEN,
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


def tree(entries):
    log = transparency.TransparencyLog([o._leaf(e) for e in entries])
    head = signed_head(log)
    return log, head, {"publicKey": LOG.jwk, "logId": "log-1", "head": head}


def trusted_log(spec):
    if spec is None:
        return None
    return o.TrustedLog(public_key=spec["publicKey"], log_id=spec["logId"], head=spec["head"])


def _ordering_cases() -> None:
    strict = policy_credential(1)
    lax = policy_credential(2)
    other_key = policy_credential(3, signer=SECOND)
    later = policy_credential(4)
    result = measured(10)
    strict_again = policy_credential(1, root="uRoot1", id="uRoot1")
    lax_context = dict(lax, proof=dict(lax["proof"], **{"@context": lax["@context"]}))
    draft = {k: v for k, v in strict.items() if k != "proof"}

    def check(name: str, policy, record, *, entries=None, marked=(), **extra) -> None:
        given = {
            "operatorPublicKey": OPERATOR.jwk,
            "evaluatorPublicKey": EVALUATOR.jwk,
        }
        if entries is not None:
            held = [_common.mb64(o._leaf(e)) if i in marked else e for i, e in enumerate(entries)]
            given["log"] = tree(entries)[2]
            given["logEntries"] = held
            given["digestEntries"] = list(marked)
        given.update(extra)
        given = {k: v for k, v in given.items() if v != "<gone>"}
        request = {
            "fn": "pacing.redline.checkOrdering",
            "policy": policy,
            "measurement": record,
            **given,
        }

        def run():
            scanned = given.get("logEntries")
            if scanned is not None:
                scanned = [o._leaf(entries[i]) if i in marked else e for i, e in enumerate(scanned)]
            reasons = r.check_ordering(
                policy,
                record,
                given.get("operatorPublicKey"),
                given.get("evaluatorPublicKey"),
                log=trusted_log(given.get("log")),
                log_entries=scanned,
                policy_history=given.get("policyHistory"),
                operator_did=given.get("operatorDid"),
                operator_public_keys=given.get("operatorPublicKeys"),
                allow_asserted_ordering=given.get("allowAssertedOrdering", False),
            )
            return {"reasons": list(reasons), "ordering": reasons.ordering}

        case(f"ordering: {name}", request, run)

    check("in order", strict, result, entries=[strict, "x", result])
    check("measured first", strict, result, entries=[result, strict])
    check("not logged", strict, result, entries=[result])
    check("the measurement not logged", strict, result, entries=[strict])
    check("superseded", strict, result, entries=[strict, lax, result])
    check("superseded by its context form", strict, result, entries=[strict, lax_context, result])
    check("superseded by another key", strict, result, entries=[strict, other_key, result])
    check(
        "superseded by a key in the list",
        strict,
        result,
        entries=[strict, other_key, result],
        operatorPublicKeys=[SECOND.jwk, None],
    )
    check("an older one appended again", lax, result, entries=[strict, lax, strict, result])
    check("the same one signed again", strict, result, entries=[strict, strict_again, result])
    check("a later one after the measurement", strict, result, entries=[strict, result, later])
    check("only a draft before", strict, result, entries=[draft, result, strict])
    check("a draft between", strict, result, entries=[strict, draft, result])
    check("held by digest before", strict, result, entries=[strict, lax, result], marked=[1])
    check("held by digest after", strict, result, entries=[strict, result, lax], marked=[2])
    check("opaque text before", strict, result, entries=[strict, json.dumps(lax), result])
    check(
        "a claimed index that differs",
        policy_credential(5, logIndex=4),
        result,
        entries=[policy_credential(5, logIndex=4), result],
    )
    check("another measurement key", strict, result, evaluatorPublicKey=OPERATOR.jwk)
    check("another operator key", strict, result, operatorPublicKey=EVALUATOR.jwk)
    check("no operator key", strict, result, operatorPublicKey="<gone>")
    check("keys that are text", strict, result, operatorPublicKeys="key")
    check(
        "only a key list", strict, result, operatorPublicKey=None, operatorPublicKeys=[OPERATOR.jwk]
    )
    check("the operator", strict, result, operatorDid=OPERATOR.did)
    check("another operator", strict, result, operatorDid="did:web:x.example")
    check("an operator that is a number", strict, result, operatorDid=3)
    check(
        "a subject naming another operator",
        policy_credential(6, operator="did:web:x.example"),
        result,
        operatorDid=OPERATOR.did,
    )
    check(
        "a subject naming no operator",
        policy_credential(6, operator="<gone>"),
        result,
        operatorDid=OPERATOR.did,
    )
    check("no log", strict, result)
    check("no scan", strict, result, log=tree([strict, result])[2])
    check("a log with no head", strict, result, log=dict(tree([strict])[2], head=None))
    check(
        "a scan that does not match",
        strict,
        result,
        log=tree([strict, result])[2],
        logEntries=[result, strict],
    )

    first, second = policy_credential(1, logIndex=0), policy_credential(2, logIndex=5)
    between = policy_credential(7, logIndex=3)
    unnumbered = policy_credential(8)
    after = measured(11, logIndex=9)
    allow = {"allowAssertedOrdering": True}
    check("asserted", first, after, policyHistory=[first, "x"], **allow)
    check("asserted, superseded", first, after, policyHistory=[between], **allow)

    # A float RFC 8785 writes in full digits still gives each record its own key.
    def wide(number: int, index: int) -> dict:
        subject = {
            "id": f"uRoot{number}",
            "operator": OPERATOR.did,
            "root": f"uRoot{number}",
            "cardinality": 3,
            "logIndex": index,
            "pad": 1e20,
        }
        return _sign_large_float(OPERATOR, r.POLICY_TYPE, subject, number)

    wide_first, wide_between = wide(9, 0), wide(10, 3)
    check(
        "asserted, superseded, with a large float",
        wide_first,
        after,
        policyHistory=[wide_first, wide_between],
        **allow,
    )
    check("asserted, one outside", second, after, policyHistory=[between], **allow)
    check("asserted, one with no index", first, after, policyHistory=[unnumbered], **allow)
    check("asserted, no history", first, after, **allow)
    check("asserted, empty history", first, after, policyHistory=[], **allow)
    check("asserted, history that is text", first, after, policyHistory="x", **allow)
    check("asserted, wrong order", second, measured(12, logIndex=2), **allow)
    check("asserted, no index", strict, after, **allow)


def _chains() -> None:
    one = policy_credential(1, logIndex=0)
    two = policy_credential(2, supersedes="uRoot1", supersedesLogIndex=0, logIndex=1)
    three = policy_credential(3, supersedes="uRoot2", logIndex=2)
    unnamed = policy_credential(4, logIndex=2)
    wrong = policy_credential(5, supersedes="uRoot1", supersedesLogIndex=7, logIndex=2)
    log, head, spec = tree([one, two, three, wrong])
    evidence = o.scan_evidence(log, [one, two, three, wrong], head)
    swapped_log, swapped_head, swapped = tree([two, one])
    swapped_evidence = o.scan_evidence(swapped_log, [two, one], swapped_head)

    def check(name: str, credentials, **extra) -> None:
        given = {"operatorPublicKey": OPERATOR.jwk, **extra}
        request = {
            "fn": "pacing.redline.verifyAmendmentChain",
            "credentials": credentials,
            **given,
        }

        def run():
            reasons = r.verify_amendment_chain(
                credentials,
                given["operatorPublicKey"],
                log=trusted_log(given.get("log")),
                evidence=given.get("evidence"),
                allow_asserted_ordering=given.get("allowAssertedOrdering", False),
            )
            return {"reasons": list(reasons), "ordering": reasons.ordering}

        case(f"chain: {name}", request, run)

    proven = {"log": spec, "evidence": evidence}
    check("proven", [one, two, three], **proven)
    check("proven, out of order", [two, one], **proven)
    check("proven, unnamed", [one, unnamed], **proven)
    check("proven, another index named", [one, wrong], **proven)
    check("proven, no evidence", [one, two], log=spec)
    check("proven, logged the other way", [one, two], log=swapped, evidence=swapped_evidence)
    check("proven, no head", [one, two], log=dict(spec, head=None), evidence=evidence)
    check("asserted and not allowed", [one, two])
    check("one version", [one])
    check("no versions", [])
    check("asserted", [one, two, three], allowAssertedOrdering=True)
    check("asserted, out of order", [three, two], allowAssertedOrdering=True)
    check("a bad one in the middle", [one, measured(12), two], allowAssertedOrdering=True)


def build() -> str:
    CASES.clear()
    _thresholds()
    _policies()
    _openings()
    _ordering_cases()
    _chains()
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
