"""
Generate the revoked-list vector (test-vectors/revoked-list/vector.json): what a
server's own list of revoked agents and grants (the file ``vouch revoke``
writes) refuses, the same in every SDK.

``credential`` is one call: a company gave an agent a grant, the agent passed a
part of it on to a helper, and the helper signed the call. Each case is a list
(``revokedList``, the text of the file) and what a verifier says to that call:
``reason`` and ``entry`` (the DID or the grant's digest on the list), or
``null`` for a call that is accepted. A list that cannot be used refuses every
call, with ``revoked_list_unavailable``.

The verdicts are written here by hand, and this script stops when the Rust core
gives another one.

Run from the repository root:

    PYTHONPATH=. python test-vectors/revoked-list/generate.py
"""

import copy
import importlib.util
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
AT = "2026-04-30T09:00:00Z"
AGENT, GRANT, GONE = "revoked_here:agent", "revoked_here:grant", "revoked_list_unavailable"


def _helpers():
    """Fixed keys and a fixed clock, from the verify-decision generator."""
    path = HERE.parent / "verify-decision" / "generate.py"
    spec = importlib.util.spec_from_file_location("vouch_verify_decision_vector", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def build():
    from vouch.crypto.multikey import encode_ed25519_public
    from vouch.delegation.grants import _rule

    h = _helpers()
    company = h.Party(31, "did:web:company.example")
    agent = h.Party(32)
    helper = h.Party(33, "did:web:Helper.example:team:Writer")
    other = h.Party(34)

    def grant(by, to, number, **kw):
        intent = {
            "action": "read",
            "resource": "https://files.example/reports",
            "delegatee": to.did,
        }
        return h.sign(
            by, intent, credential_id=f"urn:uuid:00000000-0000-4000-8000-0000000000{number}", **kw
        )

    top = grant(company, agent, 11, seconds=3600)
    sibling = grant(company, other, 12, seconds=3600)
    passed_on = grant(agent, helper, 13, parent_credential=top, seconds=1800)
    call = {"action": "read", "target": "files", "resource": "https://files.example/reports/q3"}
    from vouch.delegation.grants import grant_chain

    credential = h.sign(
        helper,
        call,
        parent_credential=grant_chain(top, passed_on),
        credential_id="urn:uuid:00000000-0000-4000-8000-000000000014",
    )

    def digest(signed):
        return _rule("contentDigest", grant=signed)

    again = copy.deepcopy(top)
    again["proof"] = [{"type": "DataIntegrityProof", "proofValue": "zAnother"}]
    bare = {k: v for k, v in passed_on.items() if k != "proof"}

    def listed(*entries, **changes):
        return json.dumps({"version": 1, "revoked": list(entries), **changes}, ensure_ascii=False)

    company_id, helper_id = "did:web:company.example", "did:web:helper.example:team:Writer"
    cases = [
        ("an empty list", listed(), None),
        ("another agent", listed({"did": other.did, "at": AT}), None),
        ("another grant of the same company", listed({"grant": digest(sibling), "at": AT}), None),
        (
            "the agent that signed the call",
            listed({"did": helper.did, "at": AT}),
            [AGENT, helper_id],
        ),
        ("the agent in the middle", listed({"did": agent.did, "at": AT}), [AGENT, agent.did]),
        (
            "the company that gave the first grant",
            listed({"did": company.did}),
            [AGENT, company_id],
        ),
        ("a DID with its key named", listed({"did": agent.did + "#key-1"}), [AGENT, agent.did]),
        ("a host in capitals", listed({"did": "did:web:COMPANY.example"}), [AGENT, company_id]),
        ("the https port", listed({"did": "did:web:company.example%3A443"}), [AGENT, company_id]),
        ("a dot after the host", listed({"did": "did:web:company.example."}), [AGENT, company_id]),
        (
            "another port is another DID",
            listed({"did": "did:web:company.example%3A8443"}),
            None,
        ),
        (
            "a path in other capitals is another DID",
            listed({"did": "did:web:helper.example:team:writer"}),
            None,
        ),
        (
            "a did:key in other capitals is another DID",
            listed({"did": agent.did.swapcase().replace("DID:KEY", "did:key")}),
            None,
        ),
        ("a longer DID is another DID", listed({"did": company.did + ":team"}), None),
        (
            "the first grant",
            listed({"grant": digest(top), "until": AT, "at": AT}),
            [GRANT, digest(top)],
        ),
        (
            "the grant that was passed on",
            listed({"grant": digest(passed_on)}),
            [GRANT, digest(passed_on)],
        ),
        ("the call itself", listed({"grant": digest(credential)}), [GRANT, digest(credential)]),
        (
            "a grant whose proof was made again",
            listed({"grant": digest(again)}),
            [GRANT, digest(top)],
        ),
        (
            "a grant whose proof is gone",
            listed({"grant": digest(bare)}),
            [GRANT, digest(passed_on)],
        ),
        (
            "one entry among others",
            listed({"did": other.did}, {"grant": digest(sibling)}, {"did": agent.did}),
            [AGENT, agent.did],
        ),
        (
            "a list with a byte order mark",
            "\ufeff" + listed({"did": agent.did}),
            [AGENT, agent.did],
        ),
        ("an empty file", "", [GONE, "it is not valid JSON"]),
        ("a file cut short", listed({"did": other.did})[:-3], [GONE, "it is not valid JSON"]),
        ("a list that is not an object", "[]", [GONE, "it is not a JSON object"]),
        ("a later version", listed(version=2), [GONE, '"version" must be 1']),
        ("no version", '{"revoked": []}', [GONE, '"version" must be 1']),
        ("no entries member", '{"version": 1}', [GONE, '"revoked" must be a list']),
        (
            "a member nobody knows",
            listed(strict=False),
            [GONE, 'it holds an unknown member "strict"'],
        ),
        (
            "a member written twice",
            '{"version": 1, "revoked": [], "revoked": []}',
            [GONE, "it is not valid JSON"],
        ),
        (
            "an entry nobody knows",
            listed({"did": other.did}, {"tool": "x"}),
            [GONE, 'entry 2 must name one "did" or one "grant"'],
        ),
        (
            "an entry that names both",
            listed({"did": other.did, "grant": digest(top)}),
            [GONE, 'entry 1 must name one "did" or one "grant"'],
        ),
        (
            "an entry with a member nobody knows",
            listed({"did": other.did, "unless": "x"}),
            [GONE, 'entry 1 holds an unknown member "unless"'],
        ),
        (
            "a DID that is none",
            listed({"did": "company.example"}),
            [GONE, 'entry 1 has a "did" that is not a DID'],
        ),
        (
            "a digest that is none",
            listed({"grant": "uEiShort"}),
            [GONE, 'entry 1 has a "grant" that is not a grant\'s digest'],
        ),
        (
            "a time that is none",
            listed({"did": other.did, "at": "today"}),
            [GONE, 'entry 1 has a "at" that is not a time'],
        ),
    ]
    keys = {p.did: encode_ed25519_public(p.pub) for p in (company, agent, helper)}
    return {
        "description": __doc__.strip().split("\n\n")[1].replace("\n", " "),
        "version": "1.0",
        "credential": credential,
        "now": h.NOW,
        "trustedRoots": [company.did],
        "resolvedKeys": keys,
        # The grants and the call carry the Ed25519 proof alone.
        "requirePostQuantum": False,
        "grants": {"top": top, "passedOn": passed_on, "sibling": sibling},
        "digests": {"top": digest(top), "passedOn": digest(passed_on), "sibling": digest(sibling)},
        "cases": [
            {
                "name": name,
                "revokedList": text,
                "expect": {
                    "valid": verdict is None,
                    "reason": verdict and verdict[0],
                    "entry": verdict and verdict[1],
                },
            }
            for name, text, verdict in cases
        ],
    }


def request(vector, case):
    """The core's decision request for one case."""
    return {
        "credential": vector["credential"],
        "now": vector["now"],
        "trustedRoots": vector["trustedRoots"],
        "resolvedKeys": vector["resolvedKeys"],
        "checkStatus": False,
        "requirePostQuantum": vector["requirePostQuantum"],
        "revokedList": case["revokedList"],
    }


def answer(vector, case):
    from vouch._corecall import call

    got = call("verify_decision", request(vector, case))
    return {"valid": got["valid"], "reason": got["reason"], "entry": got.get("revokedEntry")}


def main():
    vector = build()
    wrong = [
        f"{c['name']}: {answer(vector, c)}, not {c['expect']}"
        for c in vector["cases"]
        if answer(vector, c) != c["expect"]
    ]
    if wrong:
        raise SystemExit("\n".join(wrong))
    text = json.dumps(vector, indent=2, ensure_ascii=False) + "\n"
    (HERE / "vector.json").write_text(text, encoding="utf-8")
    print(f"wrote {len(vector['cases'])} cases")


if __name__ == "__main__":
    sys.path.insert(0, str(HERE.parents[1]))
    main()
