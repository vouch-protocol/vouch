#!/usr/bin/env python3
"""
Whole numbers in a signed document (test-vectors/exact-numbers/vector.json).

A whole number in a signed document has an exact reading only inside the
64-bit range: from -9223372036854775808 to 18446744073709551615. Every SDK
refuses to sign or verify a document that holds one outside it, anywhere,
with one message. An amount that large is written as text. A number written
with a fraction or an exponent is a double in every language, and is signed as
RFC 8785 writes it.

Each case is a document as JSON text. Read it as text: many JSON readers
change a large number while they read it. ``document`` carries a proof made
over the RFC 8785 form of the text, so a refusal is about the number and
nothing else. ``unsigned`` is the same document before signing.

JavaScript, and Go's plain ``float64``, keep no difference between ``1e+20``
and ``100000000000000000000``: they write both as the whole number. An SDK
that takes a value already read that way refuses it with
``plainNumberMessage``, and accepts the text. When signing, Python, TypeScript
and Go refuse a value they already hold as a number, such as the float
``1e20``, with ``plainNumberMessage``: RFC 8785 writes it with every digit,
so a copy in that form would be refused. The text ``1e+20``, as the C, C++,
.NET, Java and Swift SDKs pass it to the core, is signed as RFC 8785 writes
it. From ``1e+21`` up RFC 8785 keeps the exponent, and a Python float there
is signed as before. Write such a number as text.

A ``vouch-passport:`` URI carries a document as base64url text. Decoding one
reads its numbers the same way: ``passportUris`` lists the URI of some cases
above, refused with the same message or decoded.

    python test-vectors/exact-numbers/generate.py          # rewrite
    python test-vectors/exact-numbers/generate.py --check  # compare
"""

import base64
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat  # noqa: E402

from vouch.crypto import jcs, multikey  # noqa: E402

OUT = Path(__file__).with_name("vector.json")
SEED = bytes([0x4E]) * 32  # a published test key: never use it for anything else
KEY = Ed25519PrivateKey.from_private_bytes(SEED)
PUBLIC = KEY.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
MULTIKEY = multikey.encode_ed25519_public(PUBLIC)
DID = "did:key:" + MULTIKEY
METHOD = f"{DID}#{MULTIKEY}"
CONTEXT = ["https://www.w3.org/ns/credentials/v2"]

DOCUMENT = (
    '{"@context":["https://www.w3.org/ns/credentials/v2"],"type":["VerifiableCredential"],'
    '"issuer":"%s","credentialSubject":%%s}' % DID
)

IN_RANGE = [
    ("the largest whole number", '{"n":18446744073709551615}'),
    ("the smallest whole number", '{"n":-9223372036854775808}'),
    ("a large number written with an exponent", '{"n":1e+20}'),
    ("a number of 22 digits written with an exponent", '{"n":1e+21}'),
    ("a large amount written as text", '{"n":"100000000000000000001"}'),
    ("a member named with a large number", '{"100000000000000000001":1}'),
    ("a number with a fraction", '{"n":1.5}'),
]
# What a reader with one number type (JavaScript, Go's float64) writes for a
# number of a case above: a whole number outside the range.
PLAIN_NUMBER = {
    "a large number written with an exponent": "100000000000000000000",
    "a number of 22 digits written with an exponent": "1000000000000000000000",
}
OUT_OF_RANGE = [
    ("one past the largest", '{"n":18446744073709551616}', "18446744073709551616"),
    ("one below the smallest", '{"n":-9223372036854775809}', "-9223372036854775809"),
    ("an amount of 21 digits", '{"n":100000000000000000001}', "100000000000000000001"),
    ("another amount of 21 digits", '{"n":100000000000000000007}', "100000000000000000007"),
    ("an amount of 22 digits", '{"n":1000000000000000000001}', "1000000000000000000001"),
    (
        "inside a list in an object",
        '{"a":[1,{"b":[2,99999999999999999999]}]}',
        "99999999999999999999",
    ),
    (
        "after text that holds a quote",
        '{"a":"\\"1","n":18446744073709551616}',
        "18446744073709551616",
    ),
]


def _digest(value) -> bytes:
    return hashlib.sha256(jcs.canonicalize(value)).digest()


def _case(name, subject, number, extra_proof=""):
    unsigned = DOCUMENT % subject
    document = json.loads(unsigned)
    proof = {
        "@context": CONTEXT,
        "type": "DataIntegrityProof",
        "cryptosuite": "eddsa-jcs-2022",
        "created": "2026-12-24T00:00:00Z",
        "verificationMethod": METHOD,
        "proofPurpose": "assertionMethod",
    }
    if extra_proof:
        proof.update(json.loads(extra_proof))
    signature = KEY.sign(_digest(proof) + _digest(document))
    proof["proofValue"] = "z" + multikey._b58encode(signature)
    text = unsigned[:-1] + ',"proof":' + json.dumps(proof, separators=(",", ":")) + "}"
    case = {"name": name, "document": text, "unsigned": unsigned, "accepted": number is None}
    if number is not None:
        case["message"] = _message(number)
    if name in PLAIN_NUMBER:
        case["plainNumberMessage"] = _message(PLAIN_NUMBER[name])
    return case


def _message(number) -> str:
    return f"the whole number {number} is outside the 64-bit range, so it has no exact JSON reading"


# The cases whose document also travels as a vouch-passport: URI.
PASSPORT_CASES = [
    "the largest whole number",
    "an amount of 21 digits",
    "an amount of 22 digits",
    "inside the proof",
]


def _passport_uri(case):
    body = base64.urlsafe_b64encode(case["document"].encode("utf-8")).decode("ascii")
    uri = {"name": case["name"], "uri": "vouch-passport:u" + body.rstrip("=")}
    uri["accepted"] = case["accepted"]
    if "message" in case:
        uri["message"] = case["message"]
    return uri


def build() -> str:
    cases = [_case(name, subject, None) for name, subject in IN_RANGE]
    cases += [_case(name, subject, number) for name, subject, number in OUT_OF_RANGE]
    in_proof = _case(
        "inside the proof", '{"n":1}', "18446744073709551616", '{"n":18446744073709551616}'
    )
    in_proof["proofOnly"] = True
    cases.append(in_proof)
    by_name = {case["name"]: case for case in cases}
    vector = {
        "description": " ".join(__doc__.split("\n\n")[1].split()),
        "publicKeyB64": base64.b64encode(PUBLIC).decode("ascii"),
        "publicKeyMultibase": MULTIKEY,
        "seedB64": base64.b64encode(SEED).decode("ascii"),
        "verificationMethod": METHOD,
        "cases": cases,
        "passportUris": [_passport_uri(by_name[name]) for name in PASSPORT_CASES],
    }
    return json.dumps(vector, indent=2) + "\n"


def main() -> int:
    text = build()
    if "--check" in sys.argv[1:]:
        same = OUT.read_text(encoding="utf-8") == text
        print("vector.json is up to date" if same else "vector.json is out of date")
        return 0 if same else 1
    OUT.write_text(text, encoding="utf-8")
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
