"""
Generate the shared replica-grant vector (test-vectors/delegation-chain/replica.json).

Python is the source of truth. The Rust core (and WASM), the TypeScript SDK
and the Go sidecar MUST give the same answer for every case:

  - `chain_binding_problem(links)`: a chain whose grants are all bound, but
    that goes on past a replica grant (a grant whose intent carries
    `replicaOf`), is `replica_chain_too_long`. A replica grant in the last
    link is fine.
  - `check_grant_chain(grants, intent)`: refused (an error) when a grant
    before the last is a replica grant, or when the last grant is a replica
    grant and `intent` names a delegatee (a replica signing a grant).

Every identity is a did:key from a fixed seed and every time is fixed, so the
vector is byte-for-byte reproducible.

Run from the repo root:  python test-vectors/delegation-chain/generate_replica.py
"""

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from vouch.crypto import data_integrity, multikey
from vouch import credential as vc
from vouch.delegation.grants import (
    PARENT_GRANT_DIGEST,
    REPLICA_OF,
    chain_binding_problem,
    chain_links,
    check_grant_chain,
    grant_digest,
)

T0 = datetime(2026, 12, 3, 0, 0, 0, tzinfo=timezone.utc)
ACTION, TARGET, RESOURCE = "read", "inbox", "https://mail.example/inbox"


class _Key:
    def __init__(self, name: str) -> None:
        seed = hashlib.sha256(f"vouch-replica-vector:{name}".encode()).digest()
        self._raw_priv = Ed25519PrivateKey.from_private_bytes(seed)
        raw = self._raw_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.did = "did:key:" + multikey.encode_ed25519_public(raw)

    def verification_method_id(self) -> str:
        return self.did + "#" + self.did.split(":", 2)[2]


def _intent(**extra):
    out = {"action": ACTION, "target": TARGET, "resource": RESOURCE}
    out.update(extra)
    return out


def _grant(signer: _Key, intent, cid: str, parent=None):
    cred = vc.build_vouch_credential(
        issuer_did=signer.did,
        intent=intent,
        valid_seconds=86400,
        credential_id=cid,
        valid_from=T0,
    )
    if parent is not None:
        cred["credentialSubject"][PARENT_GRANT_DIGEST] = grant_digest(parent)
    cred["proof"] = data_integrity.build_proof(
        cred, signer._raw_priv, signer.verification_method_id(), created=T0
    )
    return cred


def main() -> None:
    root, parent, replica, third = (_Key(n) for n in ("root", "parent", "replica", "third"))
    call = _intent()
    # parent -> replica, marked as a replica grant.
    r = _grant(parent, _intent(delegatee=replica.did, **{REPLICA_OF: parent.did}), "urn:uuid:r-1")
    # replica -> third: the replica hands its authority on.
    onward = _grant(replica, _intent(delegatee=third.did), "urn:uuid:r-2", parent=r)
    # root -> parent, then parent -> replica under it.
    g = _grant(root, _intent(delegatee=parent.did), "urn:uuid:r-3")
    r2 = _grant(
        parent,
        _intent(delegatee=replica.did, **{REPLICA_OF: parent.did}),
        "urn:uuid:r-4",
        parent=g,
    )
    # root -> parent -> third, no replica.
    plain = _grant(parent, _intent(delegatee=third.did), "urn:uuid:r-5", parent=g)

    binding_specs = [
        ("replica_grant_last", [r], call, None),
        ("chain_past_a_replica_grant", [r, onward], call, "replica_chain_too_long"),
        ("replica_grant_under_a_root", [g, r2], call, None),
        ("no_replica_grant", [g, plain], call, None),
    ]
    binding_cases = []
    for name, grants, intent, expected in binding_specs:
        links = chain_links(grants, intent)
        got = chain_binding_problem(links)
        assert got == expected, (name, got)
        binding_cases.append({"name": name, "chain": links, "expected_reason": expected})

    check_specs = [
        ("replica_signs_a_call", [r], call, False),
        ("replica_signs_a_grant", [r], _intent(delegatee=third.did), True),
        ("grant_past_a_replica_grant", [r, onward], call, True),
        ("replica_grant_under_a_root", [g, r2], call, False),
    ]
    check_cases = []
    for name, grants, intent, expected_error in check_specs:
        message = None
        try:
            check_grant_chain(grants, intent)
        except ValueError as e:
            assert "replica_chain_too_long" in str(e), (name, e)
            message = str(e)
        assert (message is not None) == expected_error, name
        check_cases.append(
            {
                "name": name,
                "grants": grants,
                "intent": intent,
                "expected_error": expected_error,
                "expected_message": message,
            }
        )

    vector = {
        "description": (
            "Shared replica-grant vector. A replica grant is a grant whose intent "
            "carries replicaOf. chain_binding_cases: chain_binding_problem(chain) must "
            "give expected_reason (null: none); a chain that goes on past a replica grant "
            "is replica_chain_too_long. check_cases: check_grant_chain(grants, intent) must "
            "refuse (expected_error, with expected_message byte for byte) when a grant "
            "before the last is a replica grant, or when the last grant is a replica grant "
            "and intent names a delegatee."
        ),
        "replica_of": REPLICA_OF,
        "chain_binding_cases": binding_cases,
        "check_cases": check_cases,
    }
    out = Path(__file__).resolve().parent / "replica.json"
    out.write_text(json.dumps(vector, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
