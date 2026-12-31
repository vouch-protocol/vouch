#!/usr/bin/env python3
"""
Generate the shared oversight ratio vectors (``oversight.json``).

Python is the reference. Each case is one ``pacing.oversight.*`` request and
either the answer Python gives, or the words of its refusal. Builders are
compared without the proof, because the host signs.

Run:

    PYTHONPATH=. python test-vectors/pacing/gen_oversight.py          # write
    PYTHONPATH=. python test-vectors/pacing/gen_oversight.py --check  # compare
"""

import copy
import json
import sys
import uuid
from pathlib import Path

from generate import SIGNED_AT, _Signer, _sign

from vouch.profiles.pacing import _common
from vouch.profiles.pacing import oversight as o

OUT = Path(__file__).resolve().parent / "oversight.json"
WHEN = _common.iso(SIGNED_AT)
ID = f"urn:uuid:{uuid.UUID(int=900)}"
PERIOD = "2026-02"

LAB = _Signer("did:web:lab.example", 51)
AUDITOR = _Signer("did:web:auditor.example", 52)
OPERATOR = _Signer("did:web:operator.example", 53)
KEYS = {LAB.did: LAB.jwk, AUDITOR.did: AUDITOR.jwk}

CASES = []


def case(name: str, request: dict, run) -> None:
    """One request, and what Python answers or raises."""
    entry = {"name": name, "request": copy.deepcopy(request)}
    try:
        entry["answer"] = json.loads(json.dumps(run(), allow_nan=False))
    except _common.PacingError as exc:
        # Each language names this option in its own style.
        entry["error"] = "" if "expected_step" in str(exc) else str(exc)
    except (TypeError, ValueError, AttributeError):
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


def acc_json(a: o.Accumulation) -> dict:
    return {
        "total": float(a.total),
        "byClass": a.by_class,
        "receiptsUsed": a.receipts_used,
        "reasons": a.reasons,
        "skipped": a.skipped,
        "receiptKeys": a.receipt_keys,
        "weights": a.weights,
        "classes": a.classes,
    }


def book_json(book: o.NonceLedger) -> dict:
    return {"remaining": book.remaining, "consumed": sorted(book.consumed)}


def book_of(saved) -> o.NonceLedger:
    return o.NonceLedger(**copy.deepcopy(saved)) if saved is not None else o.NonceLedger()


def receipt(signer, nonce, number, **change) -> dict:
    subject = {
        "id": nonce,
        "performedBy": signer.did,
        "workClass": o.WORK_HUMAN_REVIEW,
        "independence": o.INDEPENDENCE_INTERNAL,
        "measure": 8.0,
        "unit": "reviewer-hours",
        "period": PERIOD,
        "artifacts": ["uA", "uB"],
    }
    subject.update(change)
    subject = {k: v for k, v in subject.items() if v != "<gone>"}
    return _sign(signer, o.RECEIPT_TYPE, subject, number)


def _keys_and_ledger() -> None:
    case(
        "the key of a receipt",
        {"fn": "pacing.oversight.receiptKey", "performer": LAB.did, "nonce": "n-1"},
        lambda: {"key": o.receipt_key(LAB.did, "n-1")},
    )

    for name, extra in (
        ("a receipt with the defaults", {}),
        (
            "an external receipt in another unit",
            {"independence": "external", "unit": "cases", "measure": 3},
        ),
        ("a negative measure", {"measure": -1}),
        ("no artifacts", {"artifactDigests": []}),
        ("an empty nonce", {"nonce": ""}),
        ("artifacts that are not text", {"artifactDigests": [2, 1.5, True, None, "z"]}),
    ):
        args = {
            "workClass": o.WORK_COVERAGE,
            "measure": 4,
            "period": PERIOD,
            "artifactDigests": ["uB", "uA"],
            "nonce": "n-1",
            **extra,
        }
        kwargs = {
            "work_class": args["workClass"],
            "measure": args["measure"],
            "period": args["period"],
            "artifact_digests": args["artifactDigests"],
            "nonce": args["nonce"],
        }
        kwargs.update({k: args[k] for k in ("independence", "unit") if k in args})
        case(
            name,
            {
                "fn": "pacing.oversight.oversightReceipt",
                "performer": LAB.did,
                "validFrom": WHEN,
                "id": ID,
                **args,
            },
            lambda kwargs=kwargs: bare(o.oversight_receipt(LAB, **kwargs)),
        )

    saved = {"remaining": {"a": 5, "b": 0.0, "c": 20.0}, "consumed": ["b"]}
    for name, ledger, key, measure in (
        ("a new receipt", None, "a", 8),
        ("part spent already", saved, "a", 8),
        ("a saved amount above the measure", saved, "c", 8),
        ("a spent receipt", saved, "b", 8),
        ("a negative saved amount", {"remaining": {"a": -1}}, "a", 8),
        ("a saved amount that is a bool", {"remaining": {"a": True}}, "a", 8),
        ("spent receipts as one text", {"consumed": "a"}, "a", 8),
        ("a spent receipt that is not text", {"consumed": [1]}, "a", 8),
        ("saved amounts as a list", {"remaining": []}, "a", 8),
    ):
        base = {"ledger": ledger, "key": key, "measure": measure}

        def register(ledger=ledger, key=key, measure=measure):
            book = book_of(ledger)
            book.register(key, measure)
            return {"ledger": book_json(book)}

        case(f"register: {name}", {"fn": "pacing.oversight.register", **base}, register)
        case(
            f"available: {name}",
            {"fn": "pacing.oversight.available", **base},
            lambda ledger=ledger, key=key, measure=measure: {
                "available": book_of(ledger).available(key, measure)
            },
        )

    for name, ledger, key, amount in (
        ("part of a receipt", saved, "a", 2),
        ("all of a receipt", saved, "a", 5),
        ("within the rounding room", saved, "a", 4.9999999999),
        ("a receipt never registered", None, "a", 1),
        ("a negative amount", saved, "a", -1),
        ("an amount that is a bool", saved, "a", True),
        ("an amount as text", saved, "a", "1"),
    ):

        def spend(ledger=ledger, key=key, amount=amount):
            book = book_of(ledger)
            book.spend(key, amount)
            return {"ledger": book_json(book)}

        case(
            f"spend: {name}",
            {"fn": "pacing.oversight.spend", "ledger": ledger, "key": key, "amount": amount},
            spend,
        )


def _accumulate(name, receipts, ledger=None, artifacts=("uA",), **tables) -> o.Accumulation:
    request = {
        "fn": "pacing.oversight.accumulate",
        "receipts": receipts,
        "stepArtifacts": list(artifacts),
        "period": PERIOD,
        "publicKeys": KEYS,
    }
    if ledger is not None:
        request["ledger"] = ledger
    if "class_weights" in tables:
        request["classWeights"] = tables["class_weights"]
    if "independence_weights" in tables:
        request["independenceWeights"] = tables["independence_weights"]
    made = []

    def run():
        book = book_of(ledger)
        made.append(
            o.accumulate(
                receipts,
                step_artifacts=list(artifacts),
                period=PERIOD,
                public_keys=KEYS,
                ledger=book,
                **tables,
            )
        )
        return {"accumulation": acc_json(made[0]), "ledger": book_json(book)}

    case(f"accumulate: {name}", request, run)
    return made[0] if made else None


def _steps() -> None:
    good = receipt(LAB, "n-1", 1)
    outside = receipt(AUDITOR, "n-1", 2, independence="external", workClass=o.WORK_INTERPRETABILITY)
    covered = receipt(LAB, "n-2", 3, workClass=o.WORK_COVERAGE, measure=4)
    forged = copy.deepcopy(good)
    forged["credentialSubject"]["measure"] = 80.0

    both = _accumulate("two performers, one nonce", [good, outside, covered])
    _accumulate("no receipts", [])
    _accumulate("a receipt presented twice", [good, good])
    _accumulate(
        "every way a receipt does not apply",
        [
            receipt(LAB, "p", 4, period="2026-01"),
            receipt(LAB, "a", 5, artifacts=["uZ"]),
            receipt(LAB, "c", 6, workClass="guesswork"),
            receipt(LAB, "i", 7, independence="friend"),
            receipt(LAB, "no-artifacts", 8, artifacts="<gone>"),
            receipt(LAB, "empty", 9, artifacts=[]),
            receipt(LAB, "no-class", 10, workClass="<gone>"),
        ],
    )
    _accumulate(
        "forged and unreadable receipts",
        [
            forged,
            "not a receipt",
            None,
            {},
            {"credentialSubject": {"performedBy": 5}},
            receipt(OPERATOR, "stranger", 11),
            receipt(LAB, "other-issuer", 12, performedBy=AUDITOR.did),
            {**good, "type": ["VerifiableCredential"]},
        ],
    )
    _accumulate(
        "malformed receipts",
        [
            receipt(LAB, "", 13),
            receipt(LAB, 5, 14),
            receipt(LAB, "neg", 15, measure=-1),
            receipt(LAB, "text", 16, measure="8"),
            receipt(LAB, "bool", 17, measure=True),
            receipt(LAB, "none", 18, measure="<gone>"),
        ],
    )
    _accumulate("artifacts as text", [receipt(LAB, "s", 19, artifacts="xAy")], artifacts=["A"])
    _accumulate("artifacts as an object", [receipt(LAB, "o", 20, artifacts={"uA": 1})])
    _accumulate("artifacts as a number", [receipt(LAB, "x", 21, artifacts=7)])
    _accumulate("artifacts that are numbers", [receipt(LAB, "d", 22, artifacts=[7])], artifacts=[7])
    _accumulate("a subject that is a list", [{"credentialSubject": [1]}])
    _accumulate("a subject that is empty", [{"credentialSubject": []}])
    _accumulate(
        "the caller's own weights",
        [good, outside, covered],
        class_weights={o.WORK_COVERAGE: 0, "new-class": 2.0},
        independence_weights={"external": 3},
    )
    _accumulate(
        "partly spent",
        [good, outside],
        ledger={
            "remaining": {o.receipt_key(LAB.did, "n-1"): 2.5},
            "consumed": [o.receipt_key(AUDITOR.did, "n-1")],
        },
    )

    floors = {o.WORK_HUMAN_REVIEW: 4, o.WORK_ADVERSARIAL: 1}
    for name, compute, ratio, class_floors, acc in (
        ("met", 100, 0.2, None, both),
        ("exactly met", 23, 1, None, both),
        ("ratio not met", 100, 1, None, both),
        ("floors not met", 1, 1, floors, both),
        ("an empty floor table", 1, 1, {}, both),
        ("a negative measure", -1, 1, None, both),
        ("a ratio that is a bool", 1, True, None, both),
        ("carried reasons", 1, 1, None, o.Accumulation(9.0, {}, [], [o.REASON_INVALID_PROOF])),
    ):
        case(
            f"checkRatio: {name}",
            {
                "fn": "pacing.oversight.checkRatio",
                "computeMeasure": compute,
                "ratio": ratio,
                "accumulation": acc_json(acc),
                "classFloors": class_floors,
            },
            lambda compute=compute, ratio=ratio, class_floors=class_floors, acc=acc: {
                "reasons": o.check_ratio(
                    compute_measure=compute,
                    accumulation=acc,
                    ratio=ratio,
                    class_floors=class_floors,
                )
            },
        )

    lab_key = o.receipt_key(LAB.did, "n-1")
    fresh = {"remaining": {k: 8.0 for k in both.receipt_keys}, "consumed": []}
    fresh["remaining"][o.receipt_key(LAB.did, "n-2")] = 4.0
    for name, compute, ratio, extra, ledger in (
        ("the first receipt covers it", 10, 0.5, {}, fresh),
        (
            "several receipts, with floors and a policy",
            100,
            0.2,
            {"classFloors": {o.WORK_HUMAN_REVIEW: 1}, "policyReference": "policy-7"},
            fresh,
        ),
        ("an empty policy and no floors", 1, 1, {"policyReference": "", "classFloors": {}}, fresh),
        ("nothing to spend", 0, 1, {}, fresh),
        ("ratio not met", 1000, 1, {"classFloors": {o.WORK_ADVERSARIAL: 1}}, fresh),
        (
            "spent since it was added up",
            20,
            1,
            {},
            {"remaining": {**fresh["remaining"], lab_key: 0.0}, "consumed": [lab_key]},
        ),
        (
            "a class floor spent since",
            1,
            1,
            {"classFloors": {o.WORK_HUMAN_REVIEW: 1}},
            {"remaining": {**fresh["remaining"], lab_key: 0.0}, "consumed": [lab_key]},
        ),
        ("no ledger", 1, 1, {}, None),
    ):
        request = {
            "fn": "pacing.oversight.authorizeStep",
            "operator": OPERATOR.did,
            "stepId": "step-1",
            "computeMeasure": compute,
            "ratio": ratio,
            "accumulation": acc_json(both),
            "validFrom": WHEN,
            "id": ID,
            **extra,
        }
        if ledger is not None:
            request["ledger"] = ledger

        def run(compute=compute, ratio=ratio, extra=extra, ledger=ledger):
            book = None if ledger is None else book_of(ledger)
            made = o.authorize_step(
                OPERATOR,
                step_id="step-1",
                compute_measure=compute,
                accumulation=both,
                ratio=ratio,
                policy_reference=extra.get("policyReference"),
                class_floors=extra.get("classFloors"),
                ledger=book,
            )
            return {**bare(made), "ledger": book_json(book)}

        case(f"authorizeStep: {name}", request, run)


def _checks() -> None:
    def signed(number, **change):
        subject = {
            "id": "step-1",
            "computeMeasure": 10.0,
            "oversightMeasure": 5.0,
            "requiredRatio": 0.5,
            **change,
        }
        subject = {k: v for k, v in subject.items() if v != "<gone>"}
        return _sign(OPERATOR, o.AUTHORIZATION_TYPE, subject, number)

    def floors(number, needed, given):
        return signed(number, classFloors=needed, oversightByClass=given)

    for name, authorization, expected in (
        ("holds", signed(30), None),
        ("holds at the expected ratio", signed(30), 0.5),
        ("another ratio is in force", signed(30), 0.6),
        ("below its own ratio", signed(31, oversightMeasure=4.0), None),
        ("no figures", signed(32, computeMeasure="<gone>", requiredRatio="<gone>"), None),
        ("a figure that is null", signed(33, requiredRatio=None), None),
        ("changed after signing", {**signed(30), "id": "urn:other"}, None),
        ("not a credential", "text", None),
        # A figure must be a plain number, finite and zero or more. Text never
        # counts, even text that spells a number in any digits.
        ("a ratio that is nan", signed(34, requiredRatio="nan"), None),
        ("a ratio that is NaN, at the expected ratio", signed(35, requiredRatio="NaN"), 0.5),
        ("an oversight measure that is inf", signed(36, oversightMeasure="inf"), None),
        ("an oversight measure that is Infinity", signed(37, oversightMeasure=" Infinity "), None),
        ("a compute measure that is -inf", signed(38, computeMeasure="-inf"), None),
        ("a compute measure that is nan", signed(39, computeMeasure="nan"), None),
        ("a ratio that is inf", signed(40, requiredRatio="+inf"), None),
        ("a ratio that is -nan", signed(41, requiredRatio="-nan"), None),
        ("a figure written as text", signed(42, oversightMeasure="5.0"), None),
        ("a figure that is not a number", signed(43, oversightMeasure="lots"), None),
        ("a ratio in Arabic-Indic digits", signed(44, requiredRatio="\u0660.\u0665"), 0.5),
        ("a compute measure in fullwidth digits", signed(45, computeMeasure="\uff11\uff10"), None),
        (
            "an oversight measure in mathematical digits",
            signed(46, oversightMeasure="\U0001d7d3"),
            None,
        ),
        ("a figure mixing digit scripts", signed(47, oversightMeasure="1\u0665"), None),
        ("a figure that is a boolean", signed(48, oversightMeasure=True), None),
        # A negative figure would let zero review pass.
        (
            "a negative compute measure",
            signed(49, computeMeasure=-100.0, oversightMeasure=0.0),
            0.5,
        ),
        ("a negative ratio", signed(50, requiredRatio=-0.5, oversightMeasure=0.0), None),
        (
            "a negative oversight measure",
            signed(51, oversightMeasure=-1.0, computeMeasure=0.0),
            None,
        ),
        (
            "a negative expected ratio",
            signed(52, requiredRatio=0.0, oversightMeasure=0.0),
            -0.0000000001,
        ),
        # All three figures are needed: one left out is not a zero.
        ("no compute measure", signed(60, computeMeasure="<gone>"), 0.5),
        ("no oversight measure", signed(61, oversightMeasure="<gone>", requiredRatio=0.0), None),
        ("no ratio", signed(62, requiredRatio="<gone>"), None),
        # The floors the record sets for each class of work hold for it too.
        ("its own class floors are met", floors(63, {"human-review": 4}, {"human-review": 5}), 0.5),
        (
            "a class floor it does not meet",
            floors(64, {"human-review": 6}, {"human-review": 5}),
            0.5,
        ),
        (
            "a class floor for work it does not list",
            floors(65, {o.WORK_ADVERSARIAL: 1}, {}),
            None,
        ),
        ("a class floor of zero for no work", floors(66, {o.WORK_ADVERSARIAL: 0}, {}), None),
        ("class floors and no work by class", signed(67, classFloors={"human-review": 1}), None),
        ("an empty floor table", signed(68, classFloors={}), None),
        ("floors that are null", signed(69, classFloors=None), None),
        ("floors as a list", signed(70, classFloors=["human-review"]), None),
        ("a floor written as text", floors(71, {"human-review": "1"}, {"human-review": 5}), None),
        (
            "a floor that is a boolean",
            floors(72, {"human-review": True}, {"human-review": 5}),
            None,
        ),
        (
            "work by class written as text",
            floors(73, {"human-review": 1}, {"human-review": "5"}),
            None,
        ),
        ("a negative amount of work", floors(74, {"human-review": -9}, {"human-review": -5}), None),
    ):
        request = {
            "fn": "pacing.oversight.verifyAuthorization",
            "authorization": authorization,
            "publicKey": OPERATOR.jwk,
        }
        if expected is not None:
            request["expectedRatio"] = expected
        case(
            f"verifyAuthorization: {name}",
            request,
            lambda authorization=authorization, expected=expected: {
                "reasons": o.verify_authorization(
                    authorization, OPERATOR.jwk, expected_ratio=expected
                )
            },
        )

    for name, authorization, step in (
        ("the step that was asked about", signed(30), "step-1"),
        ("another step", signed(30), "step-2"),
        ("a step in another case", signed(30), "Step-1"),
        ("an empty step", signed(30), ""),
        ("a record that names no step", signed(75, id="<gone>"), "step-1"),
        ("a record whose step is a number", signed(76, id=1), "1"),
        ("another step, changed after signing", {**signed(30), "id": "urn:other"}, "step-2"),
        ("a step that is not text", signed(30), 1),
    ):
        case(
            f"verifyAuthorization: {name}",
            {
                "fn": "pacing.oversight.verifyAuthorization",
                "authorization": authorization,
                "publicKey": OPERATOR.jwk,
                "expectedStep": step,
            },
            lambda authorization=authorization, step=step: {
                "reasons": o.verify_authorization(authorization, OPERATOR.jwk, expected_step=step)
            },
        )

    for name, receipts in (
        ("in order", [receipt(LAB, "n-1", 40), receipt(LAB, 7, 41), {}]),
        ("not a receipt", ["text"]),
    ):
        case(
            f"receiptNonces: {name}",
            {"fn": "pacing.oversight.receiptNonces", "receipts": receipts},
            lambda receipts=receipts: {"nonces": o.receipt_nonces(receipts)},
        )


def main() -> int:
    _keys_and_ledger()
    _steps()
    _checks()
    text = json.dumps({"cases": CASES}, indent=2, sort_keys=True) + "\n"
    if "--check" in sys.argv:
        if not OUT.exists() or OUT.read_text() != text:
            print(f"{OUT.name} is not what Python gives; run {Path(__file__).name}")
            return 1
        return 0
    OUT.write_text(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
