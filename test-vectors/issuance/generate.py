"""
Generate the issuance vector (test-vectors/issuance/vector.json).

Each case is one issuance request, in the JSON shape the Rust core's issuer
reads (core/vouch-core/src/issuance.rs), and what the Python reference
``vouch.signer.Signer`` gives for it with the clock fixed at the request's
``now``: the signed credential (``Signer.sign``, or ``Signer.sign_post_quantum``
for ``postQuantum``), or the refusal text it raises.

The eddsa-jcs-2022 proof is deterministic, so a credential signed with one
proof is compared byte for byte. ML-DSA-44 signatures are randomized, so for
a post-quantum credential everything but the ML-DSA-44 proofValue is compared
and that proof is verified with the public key in the request.

Run from the repository root:

    PYTHONPATH=. python test-vectors/issuance/generate.py

``issue`` below is also what tests/test_issuance_vector.py runs.
"""

import base64
import copy
import functools
import importlib
import json
import sys
from contextlib import contextmanager
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Any, Dict
from unittest import mock

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

OUT = Path(__file__).resolve().parent / "vector.json"
NOW = "2026-05-01T12:00:00Z"


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


@contextmanager
def frozen_clock(now: datetime):
    from vouch.crypto import data_integrity, data_integrity_hybrid
    from vouch import timefmt, credential as vc

    class Frozen(datetime):
        @classmethod
        def now(cls, tz=None):
            return now

    real = timefmt.resolve_now

    def resolve_now(value=None, name="now"):
        return now if value is None else real(value, name)

    # The 4.0 rule for written times: always four year digits (strftime
    # writes year 999 as "999" on some systems).
    def four_digit_years(dt):
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return timefmt.format_protocol_time(dt)

    with (
        mock.patch.object(data_integrity, "datetime", Frozen),
        mock.patch.object(data_integrity_hybrid, "datetime", Frozen),
        mock.patch.object(vc, "datetime", Frozen),
        mock.patch.object(timefmt, "resolve_now", resolve_now),
        mock.patch.object(vc, "_iso", four_digit_years),
        mock.patch.object(data_integrity, "_format_iso8601", four_digit_years),
        mock.patch.object(data_integrity_hybrid, "_format_iso8601", four_digit_years),
    ):
        yield


#: The 4.0 signer rules (applied here for a reference that does not have
#: them yet; a reference that has them gives the same answers).
INVALID_VALID_SECONDS = "valid_seconds must be a whole number of seconds greater than zero"
NOT_A_DID = "Vouch Signer requires 'did' to be a DID (did:<method>:...)"


def _rule_4_0_did(did) -> None:
    if did and not (isinstance(did, str) and did.startswith("did:") and len(did) > 4):
        raise ValueError(NOT_A_DID)


def _rule_4_0_valid_seconds(value) -> None:
    if value is None:
        return
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(INVALID_VALID_SECONDS)


def issue(request: Dict[str, Any]) -> Dict[str, Any]:
    """The reference's answer to one issuance request: {"credential"} or {"error"}."""
    from vouch import timefmt
    from vouch.signer import Signer

    req = copy.deepcopy(request)
    seed = base64.b64decode(req["ed25519Seed"])
    priv = Ed25519PrivateKey.from_private_bytes(seed)
    pub = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    jwk = json.dumps({"kty": "OKP", "crv": "Ed25519", "d": _b64u(seed), "x": _b64u(pub)})
    ml = None
    if req.get("postQuantum"):
        ml = (
            base64.b64decode(req["mldsaPublicKey"]),
            base64.b64decode(req["mldsaSecretKey"]),
        )
    now = timefmt.parse_protocol_time(req["now"])
    try:
        with frozen_clock(now):
            if req["issuer"]:
                _rule_4_0_did(req["issuer"])
            signer = Signer(private_key=jwk, did=req["issuer"], mldsa_keypair=ml)
            _rule_4_0_valid_seconds(req.get("validSeconds"))
            # The core's issuer signs the Ed25519 proof alone unless the
            # request says postQuantum: true.
            fn = (
                signer.sign_post_quantum
                if req.get("postQuantum")
                else functools.partial(signer.sign, post_quantum=False)
            )
            valid_from = req.get("validFrom")
            credential = fn(
                req.get("intent"),
                valid_seconds=req.get("validSeconds"),
                reputation_score=req.get("reputationScore"),
                delegation_chain=req.get("delegationChain"),
                parent_credential=req.get("parentCredential"),
                valid_from=timefmt.parse_protocol_time(valid_from) if valid_from else None,
                credential_id=req.get("credentialId"),
                credential_status=req.get("credentialStatus"),
                **_known_keys(req),
            )
    except (ValueError, TypeError) as e:
        return {"error": str(e)}
    return {"credential": credential}


def _known_keys(req: Dict[str, Any]) -> Dict[str, Any]:
    """What the request has at hand to check its parent grants with, as the
    Signer takes it."""
    from types import SimpleNamespace

    maps = {
        name: req.get(member) or {}
        for name, member in (
            ("ed25519", "resolvedKeys"),
            ("mldsa", "mldsaKeys"),
            ("slhdsa128", "slhdsa128Keys"),
        )
    }
    out: Dict[str, Any] = {}
    if any(maps.values()):
        out["key_resolver"] = lambda did: SimpleNamespace(
            **{name: keys.get(did) for name, keys in maps.items()}
        )
    if req.get("documents"):
        out["documents"] = req["documents"]
    return out


class Party:
    def __init__(self, seed_byte: int, did=None):
        from vouch.crypto import multikey

        self.seed = bytes([seed_byte]) * 32
        pub = (
            Ed25519PrivateKey.from_private_bytes(self.seed)
            .public_key()
            .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        )
        self.multikey = multikey.encode_ed25519_public(pub)
        self.did = did or "did:key:" + self.multikey
        self.seed_b64 = base64.b64encode(self.seed).decode()


INTENT = {
    "action": "read",
    "target": "did:web:files.example",
    "resource": "https://files.example/q3",
}
CID = "urn:uuid:00000000-0000-4000-8000-0000000000aa"


def build_cases():
    from vouch.crypto import data_integrity_hybrid
    from vouch.status import list as status_list

    grant_chain = importlib.import_module("vouch.delegation.grants")

    agent = Party(1)
    root = Party(2)
    mid = Party(3)
    web = Party(4, did="did:web:agent.example")
    ml_pub, ml_sec = data_integrity_hybrid.generate_mldsa_keypair()

    cases = []

    def add(name, party, **request):
        req = {
            "issuer": party.did,
            "intent": dict(INTENT),
            "now": NOW,
            "credentialId": CID,
            "ed25519Seed": party.seed_b64,
        }
        req.update(request)
        cases.append({"name": name, "request": req})

    add("did:key issuer", agent)
    add("did:web issuer", web)
    add("validFrom with a fraction", agent, validFrom="2026-05-01T11:59:00.750Z")
    add("validSeconds given", agent, validSeconds=60)
    add("validSeconds zero is refused", agent, validSeconds=0)
    add("validSeconds negative is refused", agent, validSeconds=-60)
    add("validSeconds fractional is refused", agent, validSeconds=1.5)
    add("validSeconds whole float is refused", agent, validSeconds=60.0)
    add("validSeconds as text is refused", agent, validSeconds="60")
    add("issuer empty", agent, issuer="")
    add("issuer not a DID", agent, issuer="agent.example")
    add("validFrom before the year 1000", agent, validFrom="0999-06-01T00:00:00Z")
    add("validFrom with nanoseconds", agent, validFrom="2026-05-01T11:59:00.0000009Z")
    add("reputation above 100 is clamped", agent, reputationScore=150)
    add("reputation below 0 is clamped", agent, reputationScore=-5)
    add(
        "credentialStatus is covered by the proof",
        agent,
        credentialStatus=(
            status_list.build_status_list_entry(
                status_list_credential="https://agent.example/status/1", status_list_index=9
            )
        ),
    )
    add(
        "a grant may leave target out",
        agent,
        intent={"action": "read", "resource": "https://files.example/", "delegatee": mid.did},
    )
    add("target missing", agent, intent={"action": "read", "resource": "https://x/y"})
    add("resource empty", agent, intent=dict(INTENT, resource=""))
    add("resource not a string", agent, intent=dict(INTENT, resource=5))
    add("action null", agent, intent=dict(INTENT, action=None))
    add("did:key of another key", agent, issuer=root.did)
    add(
        "pre-built delegationChain is attached",
        agent,
        delegationChain=[{"issuer": root.did, "subject": agent.did, "intent": dict(INTENT)}],
    )

    # Grants to sign under.
    def grant_from(party, intent, valid_from, seconds):
        r = issue(
            {
                "issuer": party.did,
                "intent": intent,
                "now": NOW,
                "credentialId": CID + "-g",
                "ed25519Seed": party.seed_b64,
                "validFrom": valid_from,
                "validSeconds": seconds,
            }
        )
        return r["credential"]

    grant_intent = {
        "action": "read",
        "target": "did:web:files.example",
        "resource": "https://files.example/",
        "delegatee": agent.did,
    }
    grant = grant_from(root, grant_intent, "2026-05-01T11:30:00Z", 3600)
    add("signed under a root grant", agent, parentCredential=grant)
    add(
        "signed under a grant, window clamped to it",
        agent,
        parentCredential=grant,
        validFrom="2026-05-01T11:00:00Z",
        validSeconds=86400,
    )
    add(
        "sub-grant names its parent by digest",
        agent,
        parentCredential=grant,
        intent={"action": "read", "resource": "https://files.example/q3", "delegatee": mid.did},
    )
    add("parent names another delegatee", mid, parentCredential=grant)
    add(
        "child resource outside the grant",
        agent,
        parentCredential=grant,
        intent=dict(INTENT, resource="https://other.example/x"),
    )
    # In a grant * is an ordinary character. A grant covers its resource and
    # what is under it, so a * never widens it.
    for granted, asked in (
        ("reports/**", "reports/q3"),
        ("reports/*", "reports/q3"),
        ("**", "reports/q3"),
        ("*", "reports/q3"),
        ("reports/q3", "reports/**"),
        ("reports/**", "reports/**"),
        ("reports", "reports/**"),
    ):
        starred = grant_from(
            root, dict(grant_intent, resource=granted), "2026-05-01T11:30:00Z", 3600
        )
        add(
            f"grant for {granted}, signing for {asked}",
            agent,
            parentCredential=starred,
            intent=dict(INTENT, resource=asked),
        )
    add(
        "child action broader than the grant",
        agent,
        parentCredential=grant,
        intent=dict(INTENT, action="write"),
    )
    unsigned = {k: v for k, v in grant.items() if k != "proof"}
    add("parent grant unsigned", agent, parentCredential=unsigned)
    no_delegatee = grant_from(
        root, dict(INTENT, resource="https://files.example/"), "2026-05-01T11:30:00Z", 3600
    )
    add("parent grant names no delegatee", agent, parentCredential=no_delegatee)
    old = grant_from(root, grant_intent, "2026-05-01T10:00:00Z", 600)
    add("parent grant expired", agent, parentCredential=old)
    add("parent is not a grant", agent, parentCredential="grant")
    add("grant chain is empty", agent, parentCredential=[])

    g1 = grant_from(root, dict(grant_intent, delegatee=mid.did), "2026-05-01T11:30:00Z", 3600)
    g2 = issue(
        {
            "issuer": mid.did,
            "now": NOW,
            "credentialId": CID + "-g2",
            "ed25519Seed": mid.seed_b64,
            "intent": dict(grant_intent, resource="https://files.example/q3"),
            "parentCredential": g1,
            "validSeconds": 1800,
        }
    )["credential"]
    add("signed under a two-grant chain", agent, parentCredential=grant_chain.grant_chain(g1, g2))
    add("a sub-grant alone is refused as a parent", agent, parentCredential=g2)
    add("grants out of order", agent, parentCredential=[g2, g1])

    # The proofs of the grants above are checked before anything is signed
    # under them, with the keys at hand.
    def changed(g, **intent):
        out = copy.deepcopy(g)
        out["credentialSubject"]["intent"].update(intent)
        return out

    def with_proof(g, proof):
        return dict(copy.deepcopy(g), proof=copy.deepcopy(proof))

    def under(name, parent, **request):
        add(name, agent, parentCredential=parent, **request)

    other_grant = grant_from(root, dict(grant_intent, action="list"), "2026-05-01T11:30:00Z", 3600)
    junk = dict(grant["proof"], proofValue="z" + "1" * 88)
    under("parent grant widened after signing", changed(grant, resource="https://"))
    under("parent grant with a junk proofValue", with_proof(grant, junk))
    under("parent grant with another grant's proof", with_proof(grant, other_grant["proof"]))
    under(
        "parent grant with no vouchVersion is malformed",
        {
            **copy.deepcopy(grant),
            "credentialSubject": {
                k: v for k, v in grant["credentialSubject"].items() if k != "vouchVersion"
            },
        },
    )
    under(
        "root grant of a chain with another grant's proof",
        [with_proof(g1, grant["proof"]), g2],
    )
    under("second grant of a chain with a junk proofValue", [g1, with_proof(g2, junk)])
    tomorrow = grant_from(root, grant_intent, "2026-05-02T12:00:00Z", 3600)
    under("a grant that starts tomorrow", tomorrow)

    def pq_grant(party, intent=grant_intent):
        r = issue(
            {
                "issuer": party.did,
                "intent": intent,
                "now": NOW,
                "credentialId": CID + "-pq",
                "ed25519Seed": party.seed_b64,
                "validFrom": "2026-05-01T11:30:00Z",
                "validSeconds": 3600,
                "postQuantum": True,
                "mldsaPublicKey": base64.b64encode(ml_pub).decode(),
                "mldsaSecretKey": base64.b64encode(ml_sec).decode(),
            }
        )
        return r["credential"]

    def damaged_pq(g):
        out = copy.deepcopy(g)
        for p in out["proof"]:
            if p["cryptosuite"] == "mldsa44-jcs-2024":
                value = p["proofValue"]
                p["proofValue"] = value[:-9] + ("A" if value[-9] != "A" else "B") + value[-8:]
        return out

    def ed25519_only(g):
        return with_proof(g, next(p for p in g["proof"] if p["cryptosuite"] == "eddsa-jcs-2022"))

    from vouch.crypto import multikey as mk

    ml_key = mk.encode_mldsa_public(ml_pub)
    company = Party(5, did="did:web:company.example")

    def document(party, *, post_quantum=False, fragment="key-1", **extra):
        methods = (
            [("key-1", party.multikey)] if fragment == "key-1" else [(fragment, party.multikey)]
        )
        if post_quantum:
            methods.append(("key-2", ml_key))
        return dict(
            {
                "@context": [
                    "https://www.w3.org/ns/did/v1",
                    "https://w3id.org/security/multikey/v1",
                ],
                "id": party.did,
                "verificationMethod": [
                    {
                        "id": f"{party.did}#{name}",
                        "type": "Multikey",
                        "controller": party.did,
                        "publicKeyMultibase": key,
                    }
                    for name, key in methods
                ],
                "assertionMethod": [f"{party.did}#{name}" for name, _ in methods],
            },
            **extra,
        )

    web_grant = grant_from(company, grant_intent, "2026-05-01T11:30:00Z", 3600)
    web_bad = changed(web_grant, resource="https://")
    own = {company.did: document(company)}
    both = {company.did: document(company, post_quantum=True)}
    under("did:web grant, its key not at hand", web_grant)
    under("did:web grant changed, its key not at hand", web_bad)
    under(
        "did:web grant, its key handed over",
        web_grant,
        resolvedKeys={company.did: company.multikey},
    )
    under(
        "did:web grant changed, its key handed over",
        web_bad,
        resolvedKeys={company.did: company.multikey},
    )
    under(
        "did:web grant, another key handed over",
        web_grant,
        resolvedKeys={company.did: root.multikey},
    )
    under(
        "did:web grant, an unusable key handed over",
        web_grant,
        resolvedKeys={company.did: "not a key"},
    )
    under("did:web grant, its document handed over", web_grant, documents=own)
    under("did:web grant changed, its document handed over", web_bad, documents=own)
    under(
        "did:web grant, a document that does not list the proof's key",
        web_grant,
        documents={company.did: document(company, fragment="key-9")},
    )
    under(
        "did:web grant, a document of another DID",
        web_grant,
        documents={company.did: document(company, id="did:web:other.example")},
    )
    under("did:web grant with one proof, a document that lists two keys", web_grant, documents=both)
    web_pq = pq_grant(company)
    under("did:web grant with both proofs, a document that lists two keys", web_pq, documents=both)
    under("did:web grant, its ML-DSA-44 proof damaged", damaged_pq(web_pq), documents=both)
    under("did:web grant with both proofs, a document that lists one key", web_pq, documents=own)
    under("did:web grant with both proofs, no key at hand", web_pq)
    key_pq = pq_grant(root)
    pinned = {"mldsaKeys": {root.did: ml_key}}
    under("did:key grant with both proofs, no ML-DSA-44 key at hand", key_pq)
    under("did:key grant with both proofs, its ML-DSA-44 key handed over", key_pq, **pinned)
    under("did:key grant, its ML-DSA-44 proof damaged, no key at hand", damaged_pq(key_pq))
    under(
        "did:key grant, its ML-DSA-44 proof damaged, its key handed over",
        damaged_pq(key_pq),
        **pinned,
    )
    under(
        "did:key grant, its ML-DSA-44 proof removed, its key handed over",
        ed25519_only(key_pq),
        **pinned,
    )
    under(
        "did:key grant, its Ed25519 proof damaged, no ML-DSA-44 key at hand",
        changed(key_pq, action="list"),
    )
    under(
        "did:key grant, another key handed over for it",
        grant,
        resolvedKeys={root.did: mid.multikey},
    )

    pq = {
        "postQuantum": True,
        "mldsaPublicKey": base64.b64encode(ml_pub).decode(),
        "mldsaSecretKey": base64.b64encode(ml_sec).decode(),
    }
    add("post-quantum proof set", agent, **pq)
    add("post-quantum proof set under a grant", agent, parentCredential=grant, **pq)

    for case in cases:
        case["expect"] = issue(case["request"])
    return cases


#: The members of a request that the parent check reads.
CHECK_MEMBERS = (
    "parentCredential",
    "now",
    "documents",
    "resolvedKeys",
    "mldsaKeys",
    "slhdsa128Keys",
)


def parent_checks(cases: list) -> list:
    """For every case that signs under a parent: what checking that parent by
    itself answers (``vouch.delegation.grants.check_parent_grants``)."""
    from vouch._corecall import call

    checks = []
    for case in cases:
        request = {m: case["request"][m] for m in CHECK_MEMBERS if m in case["request"]}
        if not isinstance(request.get("parentCredential"), (dict, list)):
            continue
        checks.append(
            {
                "name": case["name"],
                "request": request,
                "expect": call("check_parent_grants", request),
            }
        )
    return checks


def main() -> None:
    cases = build_cases()
    names = [c["name"] for c in cases]
    if len(set(names)) != len(names):
        raise SystemExit("two cases share a name")
    vector = {
        "description": (
            "Credential issuance: for each request, the credential the Python reference "
            "vouch.signer.Signer signs (sign, or sign_post_quantum for postQuantum) with its clock "
            "fixed at now, or the refusal it raises. One eddsa-jcs-2022 proof is compared byte "
            "for byte; for a post-quantum proof set, the ML-DSA-44 proofValue is randomized, so "
            "it is verified instead of compared. parentChecks holds, for every request with a "
            "parent, what checking the signatures of that parent by itself answers."
        ),
        "version": "1.0",
        "cases": cases,
        "parentChecks": parent_checks(cases),
    }
    OUT.write_text(json.dumps(vector, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {len(cases)} cases to {OUT}")


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    main()
