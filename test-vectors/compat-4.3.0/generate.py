"""
Calls made with what version 4.3.0 issued (test-vectors/compat-4.3.0/vector.json).

The files make/*.artifacts.json hold credentials, grants, sub-grants and status
lists made by the published 4.3.0 packages (make/python_artifacts.py,
make/typescript_artifacts.mjs, make/go/main.go). This script only arranges them
into verifier requests, each with the answer the "Upgrading to 4.4" section of
the changelog gives for it. It signs nothing, so it always writes the same file.

    python test-vectors/compat-4.3.0/generate.py
"""

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
URL = "https://company.example/status/agents"

NOT_KNOWN = "a proof whose key is not known"
MISSING = "a post-quantum proof is missing"
GRANT = "delegation_signature_invalid"
LIST = "delegation_status_unavailable"


def document(party, both):
    """A did:web document with the Ed25519 key, or with both keys."""
    did = party["did"]
    listed = [party["ed25519"]] + ([party["mldsa44"]] if both else [])
    methods = [
        {
            "id": f"{did}#key-{n}",
            "type": "Multikey",
            "controller": did,
            "publicKeyMultibase": key,
        }
        for n, key in enumerate(listed, 1)
    ]
    return {
        "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"],
        "id": did,
        "verificationMethod": methods,
        "assertionMethod": [m["id"] for m in methods],
    }


def cases(made):
    """``(name, request, reason, cause)`` for one producer's artifacts."""
    made_at = datetime.strptime(made["made"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    now = (made_at + timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    company, web, agent = made["company"], made["web"], made["agent"]
    pinned = {"mldsa44Keys": {company["did"]: company["mldsa44"]}}
    ed_only = {"documents": {web["did"]: document(web, both=False)}}
    both = {"documents": {web["did"]: document(web, both=True)}}

    def ask(credential, *, root=None, status=None, **more):
        request = {"credential": made["credentials"][credential], "now": now, **more}
        if root is not None:
            request["trustedRoots"] = [root["did"]]
        if status is not None:
            request["statusLists"] = {URL: made["lists"][status]}
        return request

    def key(credential, **more):
        return ask(credential, root=company, **more)

    def site(credential, **more):
        return ask(credential, root=web, **more)

    ok = (None, None)
    return [
        ("a call", ask("call"), *ok),
        (
            "a call with both proofs, the key at hand",
            ask("callBoth", mldsa44Keys={agent["did"]: agent["mldsa44"]}),
            *ok,
        ),
        ("a call under a grant", key("keyGrant"), *ok),
        ("a call under a sub-grant", key("keySubGrant"), *ok),
        # An issuer whose ML-DSA-44 key nobody knows: one proof on everything.
        (
            "did:key: a grant with a slot, a list with one proof",
            key("keyStatus", status="key"),
            *ok,
        ),
        (
            "did:key: the grant is cancelled",
            key("keyStatus", status="keyCancelled"),
            "delegation_revoked",
            None,
        ),
        (
            "did:key: a list with both proofs",
            key("keyStatus", status="keyBoth"),
            LIST,
            NOT_KNOWN,
        ),
        ("did:key: a grant with both proofs", key("keyGrantBoth"), GRANT, NOT_KNOWN),
        # The same issuer once its ML-DSA-44 key is pinned: both on everything.
        (
            "did:key, pinned: both proofs on the grant and the list",
            key("keyStatusBoth", status="keyBoth", **pinned),
            *ok,
        ),
        ("did:key, pinned: a grant with one proof", key("keyGrant", **pinned), GRANT, MISSING),
        (
            "did:key, pinned: a list with one proof",
            key("keyStatusBoth", status="key", **pinned),
            LIST,
            MISSING,
        ),
        # A did:web issuer whose document has the Ed25519 key alone.
        ("did:web, one key: a grant with one proof", site("webGrant", **ed_only), *ok),
        (
            "did:web, one key: a grant with both proofs",
            site("webGrantBoth", **ed_only),
            GRANT,
            NOT_KNOWN,
        ),
        # The same issuer once its document has both keys.
        (
            "did:web, both keys: both proofs on the grant and the list",
            site("webStatusBoth", status="webBoth", **both),
            *ok,
        ),
        ("did:web, both keys: a grant with one proof", site("webGrant", **both), GRANT, MISSING),
        (
            "did:web, both keys: a list with one proof",
            site("webStatusBoth", status="web", **both),
            LIST,
            MISSING,
        ),
    ]


def vector():
    out = []
    for path in sorted((HERE / "make").glob("*.artifacts.json")):
        made = json.loads(path.read_text(encoding="utf-8"))
        for name, request, reason, cause in cases(made):
            expect = {"valid": reason is None, "reason": reason}
            if cause is not None:
                expect["cause"] = cause
            out.append(
                {
                    "name": f"{path.name.split('.')[0]}: {name}",
                    "producer": made["producer"],
                    "request": request,
                    "expect": expect,
                }
            )
    return {
        "description": (
            "Verifier requests over credentials, grants and status lists issued by the published "
            "4.3.0 packages, with the verdict, the refusal reason and the cause for the log. "
            "Requests have the shape of test-vectors/verify-decision."
        ),
        "version": "1.0",
        "cases": out,
    }


if __name__ == "__main__":
    made = vector()
    text = json.dumps(made, indent=1, ensure_ascii=False) + "\n"
    (HERE / "vector.json").write_text(text, encoding="utf-8")
    print(f"wrote {len(made['cases'])} cases")
