#!/usr/bin/env python3
"""
Generate the shared compute custody vectors (``custody.json``).

Python is the reference. Each case is one ``pacing.custody.*`` request and
either the answer Python gives, or the words of its refusal. New records are
compared without the proof, because the host signs.

Run:

    PYTHONPATH=. python test-vectors/pacing/gen_custody.py          # write
    PYTHONPATH=. python test-vectors/pacing/gen_custody.py --check  # compare
"""

import copy
import json
import sys
import uuid
from pathlib import Path

from generate import SIGNED_AT, _Signer, _sign

from vouch.profiles.pacing import _common
from vouch.profiles.pacing import custody as c

OUT = Path(__file__).resolve().parent / "custody.json"
WHEN = _common.iso(SIGNED_AT)
ID = f"urn:uuid:{uuid.UUID(int=900)}"
PERIOD = "2026-02"

OPERATOR = _Signer("did:web:operator.example", 61)
NORTH = _Signer("did:web:north.example", 62)
SOUTH = _Signer("did:web:south.example", 63)
ISSUER = _Signer("did:web:issuer.example", 64)
KEYS = {NORTH.did: NORTH.jwk, SOUTH.did: SOUTH.jwk}

CASES = []


def case(name: str, request: dict, run) -> None:
    """One request, and what Python answers or raises."""
    entry = {"name": name, "request": copy.deepcopy(request)}
    try:
        entry["answer"] = json.loads(json.dumps(run(), allow_nan=False))
    except _common.PacingError as exc:
        entry["error"] = str(exc)
    except (TypeError, ValueError, AttributeError, KeyError):
        entry["error"] = ""
    CASES.append(entry)


def bare(credential: dict) -> dict:
    """A credential with no proof, at the fixed time and id."""
    return {
        **{k: v for k, v in credential.items() if k != "proof"},
        "validFrom": WHEN,
        "id": ID,
    }


def built(name: str, rule: str, request: dict, run) -> None:
    case(
        f"{rule}: {name}",
        {"fn": f"pacing.custody.{rule}", **request, "validFrom": WHEN, "id": ID},
        lambda: {"credential": bare(run())},
    )


def mandate(number: int = 1, **change) -> dict:
    subject = {
        "id": OPERATOR.did,
        "period": PERIOD,
        "envelope": 100,
        "issuedBy": ISSUER.did,
        **change,
    }
    subject = {k: v for k, v in subject.items() if v != "<gone>"}
    return _sign(ISSUER, c.MANDATE_TYPE, subject, number)


def receipt(signer, workload, magnitude, number, **change) -> dict:
    subject = {
        "id": workload,
        "mandate": mandate()["id"],
        "operator": OPERATOR.did,
        "provider": signer.did,
        "period": PERIOD,
        "magnitude": magnitude,
        **change,
    }
    subject = {k: v for k, v in subject.items() if v != "<gone>"}
    return _sign(signer, c.RECEIPT_TYPE, subject, number)


def ledger(entries, number: int = 70, **change) -> dict:
    subject = {
        "id": OPERATOR.did,
        "period": PERIOD,
        "entries": entries,
        "mandate": mandate()["id"],
        **change,
    }
    subject = {k: v for k, v in subject.items() if v != "<gone>"}
    return _sign(OPERATOR, c.LEDGER_TYPE, subject, number)


def _builders() -> None:
    for name, extra in (
        ("plain", {}),
        (
            "with a ceiling and shares",
            {"perWorkloadCeiling": 10, "providerEnvelopes": {NORTH.did: 60, SOUTH.did: 40}},
        ),
        ("floats are cut", {"envelope": 10.9, "perWorkloadCeiling": -0.5}),
        ("an empty share table", {"providerEnvelopes": {}, "envelope": 0}),
        ("a negative envelope", {"envelope": -1}),
        ("a negative envelope near zero", {"envelope": -0.5}),
        ("a negative ceiling", {"perWorkloadCeiling": -1}),
        ("a negative share", {"providerEnvelopes": {NORTH.did: -1}}),
        ("shares above the envelope", {"providerEnvelopes": {NORTH.did: 60, SOUTH.did: 41}}),
    ):
        args = {"operator": OPERATOR.did, "period": PERIOD, "envelope": 100, **extra}
        built(
            name,
            "computeMandate",
            {"issuer": ISSUER.did, **args},
            lambda args=args: c.compute_mandate(
                ISSUER,
                operator_did=args["operator"],
                period=args["period"],
                envelope=args["envelope"],
                per_workload_ceiling=args.get("perWorkloadCeiling"),
                provider_envelopes=args.get("providerEnvelopes"),
            ),
        )

    for name, held in (
        ("a mandate", mandate()),
        ("no id", {k: v for k, v in mandate().items() if k != "id"}),
        ("an empty id", {**mandate(), "id": ""}),
        ("an id that is a number", {**mandate(), "id": 7}),
    ):
        case(
            f"mandateId: {name}",
            {"fn": "pacing.custody.mandateId", "mandate": held},
            lambda held=held: {"mandateId": c.mandate_id(held)},
        )

    for name, extra, held in (
        ("plain", {}, mandate()),
        ("with a commitment", {"magnitudeCommitment": "uAAAA", "magnitude": 2.5}, mandate()),
        ("an empty commitment", {"magnitudeCommitment": ""}, mandate()),
        ("no workload", {"workloadId": ""}, mandate()),
        ("a negative magnitude", {"magnitude": -1}, mandate()),
        ("a mandate with no subject", {}, {"id": "urn:m"}),
        ("a mandate whose subject names no one", {}, {"id": "urn:m", "credentialSubject": {}}),
    ):
        args = {"workloadId": "w-1", "period": PERIOD, "magnitude": 5, "mandate": held, **extra}
        built(
            name,
            "allocationReceipt",
            {"signerDid": NORTH.did, **args},
            lambda args=args: c.allocation_receipt(
                NORTH,
                mandate=args["mandate"],
                workload_id=args["workloadId"],
                period=args["period"],
                magnitude=args["magnitude"],
                magnitude_commitment=args.get("magnitudeCommitment"),
            ),
        )

    for name, entries, held in (
        (
            "sorted by workload",
            [
                {"workload": "w-2", "magnitude": 3, "provider": NORTH.did},
                {"workload": "w-1", "magnitude": -4, "provider": ""},
                {"workload": "w-1", "magnitude": True, "provider": 9},
            ],
            None,
        ),
        ("no entries, with a mandate", [], mandate()),
        ("a float magnitude", [{"workload": "w", "magnitude": 1.0}], None),
        ("no workload", [{"magnitude": 1}], None),
        ("an entry that is not an object", ["w"], None),
        ("a mandate with no id", [], {"credentialSubject": {}}),
    ):
        request = {"operator": OPERATOR.did, "period": PERIOD, "entries": entries}
        if held is not None:
            request["mandate"] = held
        built(
            name,
            "declaredLedger",
            request,
            lambda entries=entries, held=held: c.declared_ledger(
                OPERATOR, period=PERIOD, entries=entries, mandate=held
            ),
        )

    for name, total, workloads in (
        ("plain", 40, None),
        ("with a count", 40.5, 3),
        ("a negative total", -1, None),
    ):
        request = {"counterparty": "did:web:other.example", "period": PERIOD}
        request["totalMagnitude"] = total
        if workloads is not None:
            request["workloadCount"] = workloads
        built(
            name,
            "providerAggregate",
            {"signerDid": NORTH.did, **request},
            lambda total=total, workloads=workloads: c.provider_aggregate(
                NORTH,
                counterparty_did="did:web:other.example",
                period=PERIOD,
                total_magnitude=total,
                workload_count=workloads,
            ),
        )


def _admission() -> None:
    shares = {NORTH.did: 30, SOUTH.did: 20}
    plain = mandate()
    capped = mandate(2, perWorkloadCeiling=10)
    shared = mandate(3, providerEnvelopes=shares)
    mandates = (
        ("no ceiling", plain, {}),
        ("a ceiling", capped, {}),
        ("shares", shared, {}),
        ("not in the shares", mandate(4, providerEnvelopes={SOUTH.did: 20}), {}),
        ("shares above the envelope", mandate(5, providerEnvelopes={NORTH.did: 101}), {}),
        ("shares as a list", mandate(6, providerEnvelopes=[1]), {}),
        ("a share that is a float", mandate(7, providerEnvelopes={NORTH.did: 1.5}), {}),
        ("an empty share table", mandate(8, providerEnvelopes={}), {}),
        ("a null share table", mandate(9, providerEnvelopes=None), {}),
        ("no envelope", mandate(10, envelope="<gone>"), {}),
        ("a float envelope", mandate(11, envelope=100.5), {}),
        ("a text ceiling", mandate(12, perWorkloadCeiling="10"), {}),
        ("a null ceiling", mandate(13, perWorkloadCeiling=None), {}),
        ("saved totals", plain, {"tally": 9, "admitted": {"w-1": 8}}),
        ("a tally below the totals", plain, {"tally": 1, "admitted": {"w-1": 8}}),
        ("a tally that is a float", plain, {"tally": 1.0}),
        ("a total that is a bool", plain, {"tally": 1, "admitted": {"w-1": True}}),
        ("totals as a list", plain, {"admitted": []}),
        ("a mandate that was changed", {**plain, "id": "urn:other"}, {}),
    )
    for name, held, saved in mandates:

        def controller(held=held, saved=saved):
            return c.AdmissionController(held, ISSUER.jwk, NORTH.did, **copy.deepcopy(saved))

        def limit(controller=controller):
            made = controller()
            found, reason = made.limit()
            return {
                "limit": found,
                "reason": reason,
                "envelope": made.envelope,
                "ceiling": made.ceiling,
            }

        base = {
            "mandate": held,
            "mandatePublicKey": ISSUER.jwk,
            "providerDid": NORTH.did,
            **saved,
        }
        case(f"admissionLimit: {name}", {"fn": "pacing.custody.admissionLimit", **base}, limit)
        _admit(f"with {name}", base, controller, "w-1", PERIOD, 5)

    saved = {"tally": 8, "admitted": {"w-1": 8}}
    for name, held, workload, period, magnitude in (
        ("the ceiling covers all parts", capped, "w-1", PERIOD, 3),
        ("up to the ceiling", capped, "w-1", PERIOD, 2),
        ("above the envelope", plain, "w-2", PERIOD, 93),
        ("above the share", shared, "w-2", PERIOD, 23),
        ("nothing at all", plain, "w-2", PERIOD, 0),
        ("another period", plain, "w-2", "2026-03", 1),
        ("a negative magnitude", plain, "w-2", PERIOD, -1),
        ("a float magnitude", plain, "w-2", PERIOD, 1.0),
        ("a bool magnitude", plain, "w-2", PERIOD, True),
        ("an empty workload", plain, "", PERIOD, 1),
    ):
        base = {
            "mandate": held,
            "mandatePublicKey": ISSUER.jwk,
            "providerDid": NORTH.did,
            **saved,
        }

        def controller(held=held):
            return c.AdmissionController(held, ISSUER.jwk, NORTH.did, **copy.deepcopy(saved))

        _admit(name, base, controller, workload, period, magnitude)


def _admit(name, base, controller, workload, period, magnitude) -> None:
    def run():
        made = controller()
        got, reason = made.admit(NORTH, workload_id=workload, period=period, magnitude=magnitude)
        return {
            "receipt": None if got is None else bare(got),
            "reason": reason,
            "tally": made.tally,
            "admitted": made.admitted,
        }

    case(
        f"admit: {name}",
        {
            "fn": "pacing.custody.admit",
            **base,
            "signerDid": NORTH.did,
            "workloadId": workload,
            "period": period,
            "magnitude": magnitude,
            "validFrom": WHEN,
            "id": ID,
        },
        run,
    )


def _reconcile() -> None:
    held = mandate()
    shared = mandate(3, providerEnvelopes={NORTH.did: 10, SOUTH.did: 20})
    entries = [{"workload": "w-1", "magnitude": 5}, {"workload": "w-2", "magnitude": 7}]
    both = [receipt(NORTH, "w-1", 5, 21), receipt(SOUTH, "w-2", 7, 22)]

    def one(name, book, receipts, against=None, tolerance=None, key=ISSUER.jwk):
        request = {
            "fn": "pacing.custody.reconcile",
            "ledger": book,
            "receipts": receipts,
            "operatorPublicKey": OPERATOR.jwk,
            "providerPublicKeys": KEYS,
        }
        kwargs = {}
        if against is not None:
            request["mandate"] = against
            request["mandatePublicKey"] = key
            kwargs = {"mandate": against, "mandate_public_key": key}
        if tolerance is not None:
            request["tolerance"] = tolerance
            kwargs["tolerance"] = tolerance
        case(
            f"reconcile: {name}",
            request,
            lambda: {
                "divergences": [
                    d.to_dict()
                    for d in c.reconcile(
                        ledger=book,
                        receipts=receipts,
                        operator_public_key=OPERATOR.jwk,
                        provider_public_keys=KEYS,
                        **kwargs,
                    )
                ]
            },
        )

    one("the books agree", ledger(entries), both, held)
    one("no mandate", ledger(entries), both)
    one(
        "one of each difference",
        ledger(
            [
                {"workload": "w-1", "magnitude": 4},
                {"workload": "w-3", "magnitude": 1},
                {"workload": "w-1", "magnitude": 4},
            ]
        ),
        both,
        held,
    )
    one("within the tolerance", ledger(entries), [receipt(NORTH, "w-1", 6, 23), both[1]], None, 1)
    one("a float tolerance", ledger(entries), [receipt(NORTH, "w-1", 6, 23), both[1]], None, 0.5)
    one(
        "over the envelope and the shares",
        ledger([{"workload": "w-1", "magnitude": 500}], mandate=shared["id"]),
        [receipt(NORTH, "w-1", 200, 24, mandate=shared["id"])],
        shared,
    )
    one(
        "entries that cannot be read",
        ledger(
            [
                {"workload": 1, "magnitude": 1},
                {"workload": "w", "magnitude": -1},
                {"workload": "w", "magnitude": 1.0},
                {},
            ]
        ),
        [],
    )
    one(
        "receipts that cannot be used",
        ledger(entries),
        [
            receipt(NORTH, "w-1", 5, 25, period="2026-01"),
            receipt(NORTH, "w-1", 5, 26, operator="did:web:else.example"),
            receipt(NORTH, "w-1", 5, 27, mandate="urn:other"),
            receipt(OPERATOR, "w-1", 5, 28),
            receipt(NORTH, "w-1", 5, 29, provider=SOUTH.did),
            receipt(NORTH, "w-1", 5, 30, provider=None),
            receipt(NORTH, "w-1", 5, 31, provider=5),
            receipt(NORTH, 9, 5, 32),
            receipt(NORTH, "w-1", -5, 33),
            {},
        ],
        held,
    )
    one("a provider that is a list", ledger(entries), [receipt(NORTH, "w", 1, 34, provider=[])])
    one("a receipt that is text", ledger(entries), ["receipt"])
    one("a ledger that was changed", {**ledger(entries), "id": "urn:changed"}, both)
    one("a ledger that is not an object", "ledger", both)
    one("a ledger for someone else", ledger(entries, id=NORTH.did), both)
    one("no entries", ledger("<gone>"), both)
    one("entries as text", ledger("w"), [])
    one("a mandate with another key", ledger(entries), both, held, key=NORTH.jwk)
    one("another mandate is named", ledger(entries, mandate="urn:other"), both, held)
    one("a mandate for another period", ledger(entries), both, mandate(40, period="2026-01"))
    one("a mandate with bad shares", ledger(entries), both, mandate(1, providerEnvelopes=5))


def main() -> int:
    _builders()
    _admission()
    _reconcile()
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
