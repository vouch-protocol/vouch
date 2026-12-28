#!/usr/bin/env python3
"""
Generate the shared simultaneous disclosure vectors (``disclosure.json``).

Python is the reference. Each case is one ``pacing.disclosure.*`` request and
either the answer Python gives, or the words of its refusal. Builders are
compared without the proof, because the host signs.

Run:

    PYTHONPATH=. python test-vectors/pacing/gen_disclosure.py          # write
    PYTHONPATH=. python test-vectors/pacing/gen_disclosure.py --check  # compare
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
from vouch.profiles.pacing import disclosure as d
from vouch.profiles.pacing import ordering as o

OUT = Path(__file__).resolve().parent / "disclosure.json"
WHEN = _common.iso(SIGNED_AT)
ID = f"urn:uuid:{uuid.UUID(int=900)}"

CONVENOR = _Signer("did:web:convenor.example", 91)
ALICE = _Signer("did:web:alice.example", 92)
BOB = _Signer("did:web:bob.example", 93)
CAROL = _Signer("did:web:carol.example", 94)
LOG = _Signer("did:web:log.example", 95)
KEYS = {s.did: s.jwk for s in (ALICE, BOB, CAROL)}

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


def blinding(label: str) -> bytes:
    return hashlib.sha256(label.encode()).digest()


def descriptor(number: int = 1, **change) -> dict:
    subject = {
        "id": "round-1",
        "convenor": CONVENOR.did,
        "participants": [ALICE.did, BOB.did, CAROL.did],
        "schema": {"unit": "score"},
        "closingIndex": 10,
        "revealIndex": 20,
        "predicate": "maximum",
        "mode": "absolute",
    }
    subject.update(change)
    subject = {k: v for k, v in subject.items() if v != "<gone>"}
    return _sign(CONVENOR, d.DESCRIPTOR_TYPE, subject, number)


ROUND = descriptor()
DIGEST = d.descriptor_digest(ROUND)


def commitment(signer, value, index, *, label=None, number=2, **change) -> dict:
    subject = {
        "id": f"round-1#{signer.did}",
        "round": "round-1",
        "descriptor": DIGEST,
        "participant": signer.did,
        "commitment": _common.blinded_commitment(
            d.commitment_payload("round-1", signer.did, DIGEST, value),
            blinding(label or signer.did),
        ),
        "logIndex": index,
    }
    subject.update(change)
    subject = {k: v for k, v in subject.items() if v != "<gone>"}
    return _sign(signer, d.COMMITMENT_TYPE, subject, number)


def reveal(signer, value, index, *, label=None, number=3, **change) -> dict:
    subject = {
        "id": f"round-1#{signer.did}",
        "round": "round-1",
        "descriptor": DIGEST,
        "participant": signer.did,
        "value": value,
        "blinding": _common.mb64(blinding(label or signer.did)),
        "logIndex": index,
    }
    subject.update(change)
    subject = {k: v for k, v in subject.items() if v != "<gone>"}
    return _sign(signer, d.REVEAL_TYPE, subject, number)


def _builders() -> None:
    base = {
        "participants": [BOB.did, ALICE.did],
        "schema": {"unit": "score"},
        "closingIndex": 10,
        "revealIndex": 20,
        "predicate": "maximum",
    }
    for name, change in (
        ("plain", {}),
        ("ordinal", {"mode": "ordinal-difference", "referenceValue": 5}),
        ("a reference in absolute mode", {"referenceValue": "2.5"}),
        ("indexes with fractions", {"closingIndex": 1.2, "revealIndex": 1.5}),
        ("the same participant twice and another", {"participants": ["b", "a", "b"]}),
        ("one participant", {"participants": ["a", "a"]}),
        ("an unknown predicate", {"predicate": "sum"}),
        ("an unknown mode", {"mode": "x"}),
        ("a reveal index too low", {"revealIndex": 10}),
        ("ordinal with no reference", {"mode": "ordinal-difference"}),
        ("a schema that is text", {"schema": "x"}),
        ("an index that is text", {"closingIndex": "10"}),
        *(
            (f"a reference in {label}", {"mode": "ordinal-difference", "referenceValue": text})
            for label, text in OTHER_DIGITS
        ),
    ):
        args = {**base, **change}
        case(
            f"open: {name}",
            {
                "fn": "pacing.disclosure.openRound",
                "convenor": CONVENOR.did,
                "roundId": "round-1",
                "validFrom": WHEN,
                "id": ID,
                **args,
            },
            lambda: bare(
                d.open_round(
                    CONVENOR,
                    round_id="round-1",
                    participants=args["participants"],
                    schema=args["schema"],
                    closing_index=args["closingIndex"],
                    reveal_index=args["revealIndex"],
                    predicate=args["predicate"],
                    mode=args.get("mode", "absolute"),
                    reference_value=args.get("referenceValue"),
                )
            ),
        )
    for name, record in (
        ("a descriptor", ROUND),
        ("an empty object", {}),
        ("text", "x"),
        ("a list", [1]),
    ):
        case(
            f"digest: {name}",
            {"fn": "pacing.disclosure.descriptorDigest", "descriptor": record},
            lambda: {"digest": d.descriptor_digest(record)},
        )
    for name, value in (("a float", 0.5), ("a whole number", 3), ("text", "4"), ("null", None)):
        case(
            f"payload: {name}",
            {
                "fn": "pacing.disclosure.commitmentPayload",
                "round": "r",
                "participant": ALICE.did,
                "descriptor": "uD",
                "value": value,
            },
            lambda: {"payload": d.commitment_payload("r", ALICE.did, "uD", value)},
        )
    secret = _common.mb64(blinding("a"))
    for name, record, value, hidden, index in (
        ("plain", ROUND, 3, secret, None),
        ("with an index", ROUND, 0.1, secret, 4),
        ("a short blinding", ROUND, 1, "uAAAA", None),
        ("a descriptor with no subject", {}, 1, secret, None),
        ("a round with no id", {"credentialSubject": {}}, 1, secret, 0),
        ("a value that is not a number", ROUND, "x", secret, None),
    ):
        for kind, rule, make in (
            ("commit", "commitMeasurement", d.commit_measurement),
            ("reveal", "revealMeasurement", d.reveal_measurement),
        ):
            request = {
                "fn": f"pacing.disclosure.{rule}",
                "participant": ALICE.did,
                "descriptor": record,
                "value": value,
                "blinding": hidden,
                "validFrom": WHEN,
                "id": ID,
            }
            if index is not None:
                request["logIndex"] = index
            case(
                f"{kind}: {name}",
                request,
                lambda: bare(
                    make(
                        ALICE,
                        descriptor=record,
                        value=value,
                        blinding=_common.unmb64(hidden),
                        log_index=index,
                    )
                ),
            )
    for name, record, size in (
        ("open", ROUND, 10),
        ("closed", ROUND, 11),
        ("a size with a fraction", ROUND, 11.9),
        ("a size that is text", ROUND, " 1_1 "),
        *((f"a size in {label}", ROUND, text) for label, text in OTHER_DIGITS),
        ("no closing index", {"credentialSubject": {}}, 1),
        ("a closing index that is null", {"credentialSubject": {"closingIndex": None}}, 1),
        ("no subject", {}, 1),
    ):
        case(
            f"is closed: {name}",
            {"fn": "pacing.disclosure.isClosed", "descriptor": record, "logSize": size},
            lambda: {"closed": d.is_closed(record, size)},
        )


def state_json(state: d.RoundState) -> dict:
    return {
        "roundId": state.round_id,
        "committed": state.committed,
        "revealed": state.revealed,
        "states": state.states,
        "reasons": state.reasons,
        "ordering": state.ordering,
        "nonCommitters": state.non_committers,
        "unrevealed": state.unrevealed,
        "disqualified": state.disqualified,
    }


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


def _rounds() -> None:
    a = commitment(ALICE, 3.0, 1)
    b = commitment(BOB, 5.0, 2)
    ra = reveal(ALICE, 3.0, 11)
    rb = reveal(BOB, 5, 12)
    allow = {"allowAssertedOrdering": True, "logSize": 30}

    def collect(name: str, commitments, reveals, record=ROUND, **extra):
        given = {
            "participantPublicKeys": KEYS,
            "convenorPublicKey": CONVENOR.jwk,
            **(extra or allow),
        }
        request = {
            "fn": "pacing.disclosure.collectRound",
            "descriptor": record,
            "commitments": commitments,
            "reveals": reveals,
            **given,
        }

        def run():
            log = given.get("log")
            if log is not None:
                log = o.TrustedLog(
                    public_key=log["publicKey"], log_id=log["logId"], head=log["head"]
                )
            return state_json(
                d.collect_round(
                    record,
                    commitments=commitments,
                    reveals=reveals,
                    participant_public_keys=given["participantPublicKeys"],
                    convenor_public_key=given["convenorPublicKey"],
                    log_size=given.get("logSize"),
                    log=log,
                    evidence=given.get("evidence"),
                    allow_asserted_ordering=given.get("allowAssertedOrdering", False),
                )
            )

        case(f"collect: {name}", request, run)

    collect("two of three", [a, b], [ra, rb])
    collect("one never opened", [a, b], [ra])
    collect("nobody", [], [])
    collect("committed twice", [a, commitment(ALICE, 4.0, 3, number=4), b], [ra, rb])

    # A float RFC 8785 writes in full digits still gives each commitment its own key.
    def wide(value, index, number):
        made = commitment(ALICE, value, index, number=number)
        subject = dict(made["credentialSubject"], pad=1e20)
        return _sign_large_float(ALICE, d.COMMITMENT_TYPE, subject, number)

    collect("committed twice, with a large float", [wide(3.0, 1, 2), wide(4.0, 3, 4)], [])
    context = dict(a, proof=dict(a["proof"], **{"@context": a["@context"]}))
    collect("one commitment in two forms", [a, context, a], [ra])
    collect("late commitment", [commitment(ALICE, 3.0, 10)], [ra])
    collect("a commitment with no index", [commitment(ALICE, 3.0, 1, logIndex="<gone>")], [])
    collect("not commitments", ["x", 3, {}, {"credentialSubject": "x"}], [None, {}, []])
    collect("a subject that is empty text", [{"credentialSubject": ""}], [])
    collect("an outsider", [commitment(LOG, 1.0, 1)], [reveal(LOG, 1.0, 11)])
    collect("signed with another key", [dict(a, proof=b["proof"])], [])
    collect("for another round", [commitment(ALICE, 3.0, 1, descriptor="uOther")], [])
    collect("a commitment that is a number", [commitment(ALICE, 3.0, 1, commitment=5)], [])
    collect("an early reveal", [a], [reveal(ALICE, 3.0, 10)])
    collect("a late reveal", [a], [reveal(ALICE, 3.0, 21)])
    collect("a reveal at the deadline", [a], [reveal(ALICE, 3.0, 20)])
    collect("a reveal of another value", [a], [reveal(ALICE, 4.0, 11)])
    collect("a reveal with another blinding", [a], [reveal(ALICE, 3.0, 11, label="x")])
    collect("a short blinding", [a], [reveal(ALICE, 3.0, 11, blinding="uAA")])
    collect("no blinding", [a], [reveal(ALICE, 3.0, 11, blinding="<gone>")])
    collect("a value that is text", [a], [reveal(ALICE, "3.0", 11)])
    collect("a value that is true", [a], [reveal(ALICE, True, 11)])
    collect("a reveal for another round", [a], [reveal(ALICE, 3.0, 11, descriptor="uOther")])
    collect("a reveal by another", [a, b], [dict(ra, proof=rb["proof"])])
    collect("revealed twice", [a], [ra, ra])
    copied = commitment(BOB, 0, 3, commitment=a["credentialSubject"]["commitment"])
    collect("a copy", [a, copied], [ra])
    collect("a copy before the owner opens", [a, copied], [])
    collect("a copy that cannot be opened", [copied, a], [reveal(BOB, 3.0, 11), ra])
    collect("the convenor's key is another", [a], [ra], convenorPublicKey=ALICE.jwk)
    for name, change in (
        ("no closing index", {"closingIndex": "<gone>"}),
        ("a closing index that is a float", {"closingIndex": 10.0}),
        ("a reveal index too low", {"revealIndex": 10}),
        ("no participants", {"participants": None}),
        ("participants that are text", {"participants": "ab"}),
        ("participants that are an object", {"participants": {ALICE.did: 1}}),
        ("participants that are a number", {"participants": 3}),
        ("no round id", {"id": "<gone>"}),
    ):
        collect(f"descriptor with {name}", [], [], descriptor(**change))
    collect("no ordering", [a], [ra], logSize=30)
    collect("not closed", [a], [ra], allowAssertedOrdering=True, logSize=10)
    collect("no size", [a], [ra], allowAssertedOrdering=True)
    collect("a size that is true", [a], [ra], allowAssertedOrdering=True, logSize=True)
    collect("a size below zero", [a], [ra], allowAssertedOrdering=True, logSize=-1)

    # The same round placed by a trusted log.
    unmarked_a = commitment(ALICE, 3.0, 1, logIndex="<gone>")
    b_here = commitment(BOB, 5.0, 1)
    entries = [unmarked_a, b_here] + [f"filler {i}" for i in range(9)]
    entries += [reveal(ALICE, 3.0, 11), reveal(BOB, 5.0, 3)]
    log = transparency.TransparencyLog([o._leaf(e) for e in entries])
    head = signed_head(log)
    trusted = {"publicKey": LOG.jwk, "logId": "log-1", "head": head}
    evidence = o.scan_evidence(log, entries, head)
    proven = {"log": trusted, "evidence": evidence}
    collect("proven", [unmarked_a, b_here], [entries[11]], **proven)
    collect("proven, a commitment written elsewhere", [unmarked_a, b], [entries[11]], **proven)
    other = {o.position_key(b_here): o.log_evidence(log, 0, head)}
    collect("proven, evidence for another record", [b_here], [], log=trusted, evidence=other)
    collect("proven, a reveal naming another index", [unmarked_a, b_here], [entries[12]], **proven)
    collect("proven, no evidence", [unmarked_a], [], log=trusted)
    collect("proven, no head", [unmarked_a], [], log=dict(trusted, head=None))

    def closure(name: str, record, commitments, reveals, size) -> None:
        state = d.collect_round(
            record,
            commitments=commitments,
            reveals=reveals,
            participant_public_keys=KEYS,
            convenor_public_key=CONVENOR.jwk,
            log_size=30,
            allow_asserted_ordering=True,
        )
        case(
            f"closure: {name}",
            {
                "fn": "pacing.disclosure.closureRecord",
                "signer": CONVENOR.did,
                "descriptor": record,
                "state": state_json(state),
                "logSize": size,
                "validFrom": WHEN,
                "id": ID,
            },
            lambda: bare(d.closure_record(CONVENOR, descriptor=record, state=state, log_size=size)),
        )

    closure("two of three", ROUND, [a, b], [ra], 30)
    closure("one disqualified", ROUND, [a, commitment(ALICE, 4.0, 3, number=4)], [], 30.5)
    closure("too early", ROUND, [a], [], 10)


def _predicates() -> None:
    def evaluate(name: str, predicate, revealed, **extra) -> None:
        record = descriptor(predicate=predicate)
        state = d.RoundState(round_id="round-1", revealed=dict(revealed))
        case(
            f"evaluate: {name}",
            {
                "fn": "pacing.disclosure.evaluatePredicate",
                "descriptor": record,
                "state": {"revealed": revealed},
                **extra,
            },
            lambda: {"evaluation": d.evaluate_predicate(record, state, **extra)},
        )

    spread = {"a": 1.0, "b": 3.5, "c": 2.0}
    close = {"a": 0.1 + 0.2, "b": 0.3, "c": 0.1}
    zeros = {"a": 0.0, "b": -0.0}
    halves = {"a": 2**-13, "b": 0.000122070312, "c": 0.000122070313}
    huge = {"a": 1e300, "b": -1e300, "c": 1e300}
    for predicate in ("maximum", "ordering", "equality"):
        for name, revealed in (
            ("spread", spread),
            ("close", close),
            ("zeros", zeros),
            ("halves", halves),
            ("huge", huge),
            ("one", {"a": 2.0}),
            ("none", {}),
        ):
            evaluate(f"{predicate} {name}", predicate, revealed)
    evaluate("threshold", "threshold-crossing", spread, threshold=2)
    evaluate("threshold, close", "threshold-crossing", close, threshold=0.3)
    evaluate("threshold, tied half", "threshold-crossing", halves, threshold=0.000122070312)
    evaluate("no threshold", "threshold-crossing", spread)
    evaluate("no threshold, nothing revealed", "threshold-crossing", {})
    evaluate("unknown", "sum", spread)
    evaluate("a predicate that is a number", 3, {})
    for name, subject, difference in (
        ("plain", {"referenceValue": 10}, -2.5),
        ("no reference", {}, 1),
        ("a reference that is text", {"referenceValue": "x"}, 1),
    ):
        record = {"credentialSubject": subject}
        case(
            f"absolute: {name}",
            {
                "fn": "pacing.disclosure.absoluteFromOrdinal",
                "descriptor": record,
                "difference": difference,
            },
            lambda: {"value": d.absolute_from_ordinal(record, difference)},
        )


def build() -> str:
    CASES.clear()
    _builders()
    _rounds()
    _predicates()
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
