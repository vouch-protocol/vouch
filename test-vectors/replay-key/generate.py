"""
Generate the replay-key vector (test-vectors/replay-key/vector.json).

A verifier with a replay store remembers each accepted credential under one
key, the same in every language, so verifiers written in different languages
can share one store:

    key = hex( SHA-256( UTF-8(issuer) || 0x00 || SHA-256( UTF-8(proofValue) ) ) )

`issuer` is the credential's issuer DID; `proofValue` is the proofValue of the
proof the verifier checked (for a proof set, the eddsa-jcs-2022 proof). The key
is 64 lowercase hex characters.

Run from the repository root:

    PYTHONPATH=. python test-vectors/replay-key/generate.py
"""

import hashlib
import json
from pathlib import Path

from vouch.replay import replay_key

CASES = [
    ("did:key", "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK", "z" + "3" * 87),
    ("did:web", "did:web:agent.example.com", "z5kF9hZBhVg1bLzN7mJ3Qx2vWcTnR8yPpDsE4aUfHj6KoLmXq"),
    ("did:web with port", "did:web:agent.example.com%3A8443", "z5kF9hZBhVg1bLzN7mJ3Qx2vWcTnR8y"),
    ("did:web with path", "did:web:example.com:users:alice", "zSig"),
    ("same proof, other issuer", "did:web:other.example.com", "zSig"),
    ("characters moved across the boundary", "did:web:example.com:users:alicez", "Sig"),
    ("long base64url proof value", "did:web:pq.example", "u" + "A" * 3226),
]


def _independent(issuer: str, proof_value: str) -> str:
    inner = hashlib.sha256(proof_value.encode("utf-8")).digest()
    return hashlib.sha256(issuer.encode("utf-8") + b"\x00" + inner).hexdigest()


def main() -> None:
    cases = []
    for name, issuer, proof_value in CASES:
        key = replay_key(issuer, proof_value)
        if key != _independent(issuer, proof_value):
            raise SystemExit(f"{name}: vouch.replay.replay_key disagrees with the definition")
        cases.append({"name": name, "issuer": issuer, "proofValue": proof_value, "key": key})
    keys = [c["key"] for c in cases]
    if len(set(keys)) != len(keys):
        raise SystemExit("two cases share a key")
    vector = {
        "description": (
            "Replay store key shared by every Vouch Protocol implementation: "
            "hex(SHA-256(UTF-8(issuer) || 0x00 || SHA-256(UTF-8(proofValue)))), 64 lowercase "
            "hex characters. issuer is the credential's issuer DID; proofValue is the "
            "proofValue of the proof the verifier checked (the eddsa-jcs-2022 member of a "
            "proof set). For each case, compute key from issuer and proofValue."
        ),
        "version": "1.0",
        "cases": cases,
    }
    out = Path(__file__).parent / "vector.json"
    out.write_text(json.dumps(vector, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {out}: {len(cases)} cases")


if __name__ == "__main__":
    main()
