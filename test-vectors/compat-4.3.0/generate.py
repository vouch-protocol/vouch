"""
Calls made with what version 4.3.0 issued (test-vectors/compat-4.3.0/vector.json).

The files make/*.artifacts.json hold credentials, grants, sub-grants and status
lists made by the published 4.3.0 packages (make/python_artifacts.py,
make/typescript_artifacts.mjs, make/go/main.go). This script only arranges them
into verifier requests, each with the answer the "Upgrading to 4.4" section of
the changelog gives for it, or the answer of 5.0 with the reason it changed.
It signs nothing, so it always writes the same file.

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


def mldsa_key(party):
    """The party's ML-DSA-44 public key as 5.0 writes it. 4.3.0 wrote it in
    base58btc ("z"), which 5.0 refuses; the key itself is the same, so it is
    written again in base64url ("u")."""
    from vouch.crypto import multikey

    old = party["mldsa44"]
    decoded = multikey._b58decode(old[1:])
    assert old.startswith("z") and len(decoded) == 1312 + 2, len(decoded)
    return multikey.encode_mldsa_public(decoded[2:])


def document(party, both):
    """A did:web document with the Ed25519 key, or with both keys."""
    did = party["did"]
    listed = [party["ed25519"]] + ([mldsa_key(party)] if both else [])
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
    pinned = {"mldsaKeys": {company["did"]: mldsa_key(company)}}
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
            ask("callBoth", mldsaKeys={agent["did"]: mldsa_key(agent)}),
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


#: Why 5.0 gives another answer than 4.4 did, by the reason 5.0 gives.
WHY = {
    "a post-quantum proof is required": (
        "5.0 requires the post-quantum proof by default, and this 4.3.0 artifact "
        "carries the Ed25519 proof alone"
    ),
    GRANT: (
        "5.0 requires the post-quantum proof by default, and a grant in this chain "
        "carries the Ed25519 proof alone"
    ),
    LIST: (
        "5.0 requires the post-quantum proof by default, and this status list "
        "carries the Ed25519 proof alone"
    ),
    "missing_mldsa_key": (
        "5.0 requires the post-quantum proof by default, and no ML-DSA key is known for "
        "a grant in this chain, so it says the key is missing"
    ),
}


def decide(request):
    """The verdict of this version for one request: valid, reason, cause."""
    from vouch._corecall import call

    got = call("verify_decision", request)
    return got["valid"], got["reason"], got.get("cause")


def vector():
    out = []
    for path in sorted((HERE / "make").glob("*.artifacts.json")):
        made = json.loads(path.read_text(encoding="utf-8"))
        producer = path.name.split(".")[0]
        for name, request, reason, cause in cases(made):
            was = {"valid": reason is None, "reason": reason}
            if cause is not None:
                was["cause"] = cause
            valid, now_reason, now_cause = decide(request)
            expect = {"valid": valid, "reason": now_reason}
            if now_cause is not None:
                expect["cause"] = now_cause
            case = {
                "name": f"{producer}: {name}",
                "producer": made["producer"],
                "request": request,
                "expect": expect,
            }
            if expect != was:
                # The answer 4.4 gave still holds for a verifier that opts out.
                case["why"] = WHY[now_reason]
                opted = dict(request, requirePostQuantum=False)
                got = decide(opted)
                assert got == (was["valid"], was["reason"], was.get("cause")), (name, got)
                out.append(case)
                case = {
                    "name": f"{producer}: {name}, with requirePostQuantum false",
                    "producer": made["producer"],
                    "request": opted,
                    "expect": was,
                }
            out.append(case)
    return {
        "description": (
            "Verifier requests over credentials, grants and status lists issued by the published "
            "4.3.0 packages, with the verdict, the refusal reason and the cause for the log. "
            "Requests have the shape of test-vectors/verify-decision. Where 5.0 answers "
            "otherwise than 4.4, `why` says so in one line, and the next case asks again "
            "with requirePostQuantum false and gets the answer 4.4 gave. ML-DSA keys are "
            "written in base64url, as 5.0 reads them."
        ),
        "version": "1.0",
        "cases": out,
    }


if __name__ == "__main__":
    made = vector()
    text = json.dumps(made, indent=1, ensure_ascii=False) + "\n"
    (HERE / "vector.json").write_text(text, encoding="utf-8")
    print(f"wrote {len(made['cases'])} cases")
