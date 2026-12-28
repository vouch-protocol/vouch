"""
Generate the shared grant-epoch interop vector.

Python is the source of truth. The TypeScript and Go guards MUST give the
expected refusal note for every case:

- ``links`` is the verified delegation chain, root first: each link's
  ``subject`` (the grant's delegate) and the grant's ``intent``.
- ``epochs`` is what the guard's epoch source answers for a DID, as written
  (a DID it does not list has no known epoch). With ``source_fails`` true the
  source raises for every DID.
- ``expected`` is the refusal note, or null when the chain's epochs hold.
  With ``expected_code`` set (a source that raises), only the note's code,
  the text before its first ":", is compared, since it then names an error
  type that differs by language.

Run from the repo root:  python test-vectors/grant-epoch/generate.py [--check]
"""

import json
import sys
from pathlib import Path

from vouch.guard._epochs import MAX_GRANT_EPOCH, grant_epoch_refusal

A, B, C = "did:web:a.example", "did:web:b.example", "did:web:c.example"


def grant(subject, **epoch):
    intent = {"action": "pay", "target": "t", "resource": "r", "delegatee": subject}
    if "epoch" in epoch:
        intent["delegateeEpoch"] = epoch["epoch"]
    return {"subject": subject, "intent": intent}


def cases():
    out = []

    def add(name, links, epochs, source_fails=False):
        out.append({"name": name, "links": links, "epochs": epochs, "source_fails": source_fails})

    add("equal", [grant(A, epoch=3)], {A: 3})
    add("zero_equal", [grant(A, epoch=0)], {A: 0})
    add("largest_equal", [grant(A, epoch=MAX_GRANT_EPOCH)], {A: MAX_GRANT_EPOCH})
    add("whole_number_written_with_a_point", [grant(A, epoch=3.0)], {A: 3})
    add("missing", [grant(A)], {A: 3})
    add("stale", [grant(A, epoch=2)], {A: 3})
    add("ahead", [grant(A, epoch=4)], {A: 3})
    add("delegate_unknown", [grant(A, epoch=3)], {})
    add("source_fails", [grant(A, epoch=3)], {A: 3}, source_fails=True)
    for label, value in (
        ("text", "3"),
        ("bool", True),
        ("negative", -1),
        ("too_large", MAX_GRANT_EPOCH + 1),
        ("fraction", 3.5),
        ("null", None),
        ("list", [3]),
        ("object", {"epoch": 3}),
    ):
        add(f"malformed_{label}", [grant(A, epoch=value)], {A: 3})
    for label, value in (
        ("text", "3"),
        ("bool", True),
        ("negative", -1),
        ("fraction", 3.5),
        ("too_large", MAX_GRANT_EPOCH + 1),
    ):
        add(f"source_answer_{label}_is_unknown", [grant(A, epoch=3)], {A: value})
    add("source_answer_with_a_point", [grant(A, epoch=3)], {A: 3.0})
    add("intent_not_an_object", [{"subject": A, "intent": None}], {A: 3})
    add("empty_subject", [grant("", epoch=3)], {"": 3})
    add("earlier_without_epoch", [grant(B), grant(A, epoch=3)], {A: 3})
    add("earlier_equal", [grant(B, epoch=1), grant(A, epoch=3)], {A: 3, B: 1})
    add("earlier_stale", [grant(B, epoch=1), grant(A, epoch=3)], {A: 3, B: 2})
    add("earlier_ahead", [grant(B, epoch=2), grant(A, epoch=3)], {A: 3, B: 1})
    add("earlier_unknown", [grant(B, epoch=1), grant(A, epoch=3)], {A: 3})
    add("earlier_malformed", [grant(B, epoch="1"), grant(A, epoch=3)], {A: 3, B: 1})
    add("last_checked_first", [grant(B, epoch=1), grant(A, epoch=2)], {A: 3, B: 2})
    add(
        "middle_stale",
        [grant(C, epoch=5), grant(B, epoch=1), grant(A, epoch=3)],
        {A: 3, B: 2, C: 5},
    )
    add("earlier_missing_last_missing", [grant(B, epoch=1), grant(A)], {A: 3, B: 1})
    return out


def expected(case):
    epochs = case["epochs"]

    def epoch_of(did):
        if case["source_fails"]:
            raise RuntimeError("the epoch source cannot answer")
        return epochs.get(did)

    links = [(link["subject"], link["intent"]) for link in case["links"]]
    note = grant_epoch_refusal(links, epoch_of)
    if case["source_fails"]:
        return {"expected_code": note.split(":", 1)[0] if note else None}
    return {"expected": note}


def main():
    built = []
    for case in cases():
        built.append({**case, **expected(case)})
    vector = {
        "description": (
            "Grant epochs: a guard that knows each delegate's authority epoch accepts "
            "a delegated call only when the last grant records intent.delegateeEpoch "
            "equal to the epoch it knows for the caller, and every earlier grant that "
            "records one equals the epoch it knows for that grant's delegate (strict "
            "equality). A whole number from 0 to 2^53 - 1; 3.0 reads as 3. The last "
            "grant is checked first; a note for an earlier grant names it (link=<index>)."
        ),
        "cases": built,
    }
    out = Path(__file__).resolve().parent / "vector.json"
    text = json.dumps(vector, indent=2) + "\n"
    if "--check" in sys.argv:
        if out.read_text(encoding="utf-8") != text:
            sys.exit(f"{out} is stale: run this script")
        print(f"{out}: up to date")
        return
    out.write_text(text, encoding="utf-8")
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
