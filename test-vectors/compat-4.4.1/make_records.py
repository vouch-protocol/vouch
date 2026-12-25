"""
Records made by version 4.4.1 (test-vectors/compat-4.4.1/records.json).

Audit trails, signed heads and exports, oversight attestations, outcome
commitments and attestations, transparency log heads and receipts, a reasoned
action, capability links and Merkle proofs, as the published 4.4.1 package
writes them, by a did:web signer and by a did:key signer. Later versions keep
accepting them (tests/test_signed_records.py). The keys are fixed test keys.

The output is kept as it was made. To make it again, use that release:

    pip install vouch-protocol==4.4.1
    python make_records.py records.json
"""

import base64
import json
import os
import sys
import tempfile
from datetime import datetime, timezone
from importlib import metadata

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from vouch import Signer
from vouch.accountability import audit_trail as at
from vouch.accountability import outcomes as oc
from vouch.accountability import transparency as tl
from vouch.crypto import data_integrity as di
from vouch.crypto import multikey
from vouch.crypto.merkle import MerkleTree
from vouch.profiles import reasoning as rs
from vouch.profiles.reasoning import caveats as cv

AT = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)
DEEP = 140  # levels, more than a new entry may nest


def _b64u(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _signer(seed, did=None):
    """A Signer with a fixed key, and its public JWK."""
    raw = bytes([seed]) * 32
    key = Ed25519PrivateKey.from_private_bytes(raw).public_key()
    public = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    jwk = {"kty": "OKP", "crv": "Ed25519", "x": _b64u(public)}
    did = did or "did:key:" + multikey.encode_ed25519_public(public)
    return Signer(private_key=json.dumps(dict(jwk, d=_b64u(raw))), did=did), json.dumps(jwk)


def _trail(signer, path):
    trail = at.AuditTrail(path)
    trail.append(
        "charge",
        actor=signer.did,
        resource="invoices/42",
        decision="allowed",
        metadata={
            "most": 18446744073709551615,
            "least": -9223372036854775808,
            "rate": 1.5,
            "big": 1e20,
            "huge": 1e21,
            "tiny": 1e-7,
            "names": ["\u00e9", "\u6f22"],
            "nested": {"a": [1, {"b": None}]},
        },
        timestamp="2026-12-01T09:00:00Z",
    )
    trail.append(
        "refund", actor=signer.did, decision="denied", timestamp="2026-12-01T09:00:01.250Z"
    )
    deep = level = {}
    for _ in range(DEEP):
        level["d"] = {}
        level = level["d"]
    trail.append("note", actor=signer.did, metadata=deep, timestamp="2026-12-01T09:00:02Z")
    return trail


def _records(signer, public, folder):
    path = os.path.join(folder, "trail.jsonl")
    trail = _trail(signer, path)
    head = at.signed_head(trail, signer)
    # Heads from before 4.4 name a did:key signer's key as #key-1.
    older = {k: v for k, v in head.items() if k != "proof"}
    older["proof"] = di.build_proof(older, signer._raw_priv, signer.did + "#key-1")

    terms = {"method": "market", "resolutionCriteria": "price at expiry"}
    public_claim, public_secret = oc.commit_outcome(
        signer,
        claim={"asset": "XYZ", "price": 1e20},
        settlement=terms,
        valid_from=AT,
        credential_id="urn:uuid:1",
    )
    private_claim, private_secret = oc.commit_outcome(
        signer,
        claim={"asset": "ABC", "n": 7},
        private=True,
        salt=b"\x05" * 32,
        settlement=terms,
        valid_from=AT,
        credential_id="urn:uuid:2",
    )

    log = tl.TransparencyLog()
    actions = [{"action": "act", "i": i, "x": 1e20} for i in range(5)]
    for action in actions[:3]:
        log.append(action)
    old_head = tl.sign_tree_head(signer, log, log_id="log", timestamp=AT)
    for action in actions[3:]:
        log.append(action)
    new_head = tl.sign_tree_head(signer, log, log_id="log", timestamp=AT)

    document = {
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "issuer": signer.did,
        "n": [1e20, -1e19, 1e21, 1e300, 18446744073709551615, -9223372036854775808, 1.5],
    }
    document["proof"] = di.build_proof(document, signer._raw_priv, signer.verification_method_id())

    intent = {"action": "pay", "target": "bank", "resource": "pay/bob", "amount": 5}
    anchor = rs.evidence_anchor("price checked", "urn:x", evidence={"price": 1})
    reasoned = rs.sign_reasoned_action(
        signer, intent=intent, justification=rs.build_justification(intent, [anchor])
    )

    helper, helper_key = _signer(30)
    root = cv.build_capability(
        signer,
        to=helper.did,
        attenuation={"action": "refund"},
        caveats=[cv.value_ceiling("cap", limit=200)],
        valid_from=AT,
        valid_seconds=3600,
    )
    leaf = cv.build_capability(
        helper,
        to="did:web:end.example",
        attenuation={"action": "refund"},
        parent=root,
        valid_from=AT,
        valid_seconds=600,
    )
    with open(path, encoding="utf-8") as handle:
        lines = handle.read()
    return {
        "did": signer.did,
        "publicKeyJwk": public,
        "trail": lines,
        "head": head,
        "olderHead": older,
        "export": at.signed_export(trail, signer),
        "emptyExport": at.signed_export(at.AuditTrail(), signer),
        "oversight": at.build_human_oversight_attestation(
            signer,
            reviewer="did:web:alice.example",
            action_ref=trail.head,
            decision="approved",
            note="ok",
            reviewed_at="2026-12-01T09:05:00Z",
        ),
        "commitment": public_claim,
        "privateCommitment": private_claim,
        "attestation": oc.attest_outcome(
            signer,
            commitment=public_claim,
            outcome={"result": "up"},
            secret=public_secret,
            matches=True,
        ),
        "privateAttestation": oc.attest_outcome(
            signer, commitment=private_claim, outcome={"result": "up"}, secret=private_secret
        ),
        "oldTreeHead": old_head,
        "newTreeHead": new_head,
        "consistency": log.consistency_proof(3),
        "receipts": [
            {"entry": action, "index": i, "proof": log.inclusion_proof(i), "sth": new_head}
            for i, action in enumerate(actions)
        ],
        "document": document,
        "reasonedAction": reasoned,
        "capability": [root, leaf],
        "capabilityKeys": {signer.did: public, helper.did: helper_key},
    }


def main():
    version = metadata.version("vouch-protocol")
    sets = {}
    for name, did, seed in (("didWeb", "did:web:agent.example.com", 11), ("didKey", None, 12)):
        signer, public = _signer(seed, did)
        with tempfile.TemporaryDirectory() as folder:
            sets[name] = _records(signer, public, folder)
    trees = []
    for size in range(1, 10):
        tree = MerkleTree(leaves=[b"leaf%d" % i for i in range(size)])
        proofs = [tree.proof(i).to_dict() for i in range(size)]
        trees.append({"size": size, "root": tree.root_multibase(), "proofs": proofs})
    made = {"madeBy": f"vouch-protocol {version}", "sets": sets, "merkleTrees": trees}
    with open(sys.argv[1], "w", encoding="utf-8") as handle:
        json.dump(made, handle, separators=(",", ":"))
        handle.write("\n")


if __name__ == "__main__":
    main()
