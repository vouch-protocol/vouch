"""Record the Python refusal text for each failing case of the recovery vector.

Run from the repository root, after test-vectors/recovery/generate.py:

    PYTHONPATH=. python3 packages/sdk-ts/tests/fixtures/recovery/make_python_errors.py

Writes python-errors.json next to this file: the case name and the message
vouch.identity.recovery.recover_identity raises for it. The TypeScript test checks that
recoverIdentity refuses each case with the same words.
"""

import json
import os

from vouch.identity.recovery import recover_identity

HERE = os.path.dirname(os.path.abspath(__file__))
VECTOR = os.path.join(HERE, "..", "..", "..", "..", "..", "test-vectors", "recovery", "vector.json")


def main() -> None:
    with open(VECTOR) as f:
        vector = json.load(f)
    out = {}
    for case in vector["cases"]:
        if not case["expected"].get("error"):
            continue
        try:
            recover_identity(case["input"]["shares"], did=case["input"]["did"] or None)
        except ValueError as e:
            out[case["name"]] = str(e)
            continue
        raise SystemExit(f"{case['name']}: Python recovered it")
    with open(os.path.join(HERE, "python-errors.json"), "w") as f:
        json.dump(out, f, indent=2)
        f.write("\n")


if __name__ == "__main__":
    main()
