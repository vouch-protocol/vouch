"""
Write test-vectors/http-body/vector.json: what a request body says that carries
its credential itself (``vouchProtocol``), and the resource the credential
signs. Each case has the ``body`` text and one answer:

* ``proofs`` (the credential, the live pass and the session proof it carries)
  with ``rest`` (the canonical text of the other members) and ``resource`` (what
  the credential must name for a POST to ``url``),
* ``proofs`` null for a body that carries none, which is signed as its bytes, or
* ``problem``: the detail with which a guard refuses it.

    PYTHONPATH=. python test-vectors/http-body/generate.py
"""

import json
import os
import sys
from typing import Any, Dict

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from vouch import _corecall  # noqa: E402
from vouch.guard import http_resource  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
URL = "https://api.example/charge"
P = '"vouchProtocol": '

CASES = {
    "a credential": "{" + P + '{"credential": {"id": "c"}}, "amount": 5}',
    "all three": "{" + P + '{"credential": {}, "livePass": {}, "sessionProof": {}}, "amount": 5}',
    "a session proof with two signatures": "{"
    + P
    + '{"credential": {}, "livePass": {}, "sessionProof": [{"a": 1}, {"b": 2}]}, "amount": 5}',
    "nothing beside it": "{" + P + '{"credential": {}}}',
    "an empty member": '{"amount": 5, ' + P + "{}}",
    "spaces, order and escapes do not count": '{ "b" : "\\u00e9", "a":\t[1, 2.50] ,\n '
    + P
    + "{} }",
    "the name written with an escape": '{"vouch\\u0050rotocol": {}, "amount": 5}',
    "a whole number past 2^53": "{" + P + '{}, "n": 9007199254740993, "m": -9223372036854775808}',
    "numbers with exponents": "{" + P + '{}, "n": 1e21, "m": 5E-7, "z": -0}',
    "the name further down is signed": "{" + P + '{}, "x": {' + P + "1}}",
    "names in order of UTF-16": "{" + P + '{}, "\\ud83d\\ude00": 1, "\\ufb33": 2}',
    "no member": '{"amount": 5}',
    "the name further down alone": '{"x": {' + P + "{}}}",
    "the name in a text": '{"note": "vouchProtocol"}',
    "a list": "[{" + P + "{}}]",
    "a form": "amount=5&vouchProtocol=x",
    "nothing": "",
    "the member twice": "{" + P + "{}, " + P + "{}}",
    "the member twice, once with an escape": "{" + P + '{}, "vouch\\u0050rotocol": {}}',
    "another name twice": "{" + P + '{}, "a": 1, "a": 2}',
    "a name twice further down": "{" + P + '{}, "x": [{"a": 1, "a": 2}]}',
    "a name twice in the credential": "{" + P + '{"credential": {"a": 1, "a": 2}}}',
    "a whole number past 64 bits": "{" + P + '{}, "n": 18446744073709551616}',
    "a decimal that reads back as another number": "{" + P + '{}, "n": 1.2345678901234567e19}',
    "NaN": "{" + P + '{}, "n": NaN}',
    "half a character": "{" + P + '{}, "n": "\\ud800"}',
    "text after the object": "{" + P + "{}} x",
    "a byte order mark": "\ufeff{" + P + "{}}",
    "a credential as text": "{" + P + '{"credential": "{}"}}',
    "a live pass that is null": "{" + P + '{"credential": {}, "livePass": null}}',
    "a member nobody knows": "{" + P + '{"credential": {}, "more": {}}}',
    "a member that is a list": "{" + P + "[]}",
    "a credential that is a list": "{" + P + '{"credential": [{}, {}]}}',
    "a session proof that is a list of one": "{" + P + '{"credential": {}, "sessionProof": [{}]}}',
    "a session proof that is a list of three": "{"
    + P
    + '{"credential": {}, "sessionProof": [{}, {}, {}]}}',
    "a session proof that is a list of texts": "{"
    + P
    + '{"credential": {}, "sessionProof": ["a", "b"]}}',
}


def answer(body: str) -> Dict[str, Any]:
    said = _corecall.call("policy_rules", {"fn": "bodyProofs", "body": body})
    if said.get("proofs") is not None:
        said["resource"] = http_resource("POST", URL, said["rest"].encode("utf-8"))
    return said


def main() -> None:
    vector = {
        "description": "Request bodies that carry their credential in the member vouchProtocol. "
        "Written by test-vectors/http-body/generate.py.",
        "url": URL,
        "cases": [{"name": n, "body": b, "expect": answer(b)} for n, b in CASES.items()],
    }
    with open(os.path.join(HERE, "vector.json"), "w", encoding="utf-8") as f:
        json.dump(vector, f, indent=1)
        f.write("\n")


if __name__ == "__main__":
    main()
