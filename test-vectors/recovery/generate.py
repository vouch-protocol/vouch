"""Write test-vectors/recovery/vector.json from the Python reference (vouch.recovery).

Run from the repository root:  python3 test-vectors/recovery/generate.py

Splitting draws fresh randomness and a fresh ML-DSA-44 key, so every run writes
new shares. Each run's output is an equally valid vector: what every port must
reproduce is the recovery, not the split.
"""

import base64
import json
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from vouch.keys import KeyPair, new_post_quantum_key  # noqa: E402
from vouch.recovery import SHARE_PREFIX, split_identity, split_secret  # noqa: E402

from jwcrypto import jwk  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402


def keypair(seed: bytes, did, post_quantum: bool) -> KeyPair:
    key = jwk.JWK.from_pyca(Ed25519PrivateKey.from_private_bytes(seed))
    pair = KeyPair(
        private_key_jwk=key.export_private(), public_key_jwk=key.export_public(), did=did
    )
    if post_quantum:
        pair.additional_keys.append(new_post_quantum_key())
    return pair


def public_b64(seed: bytes) -> str:
    raw = (
        Ed25519PrivateKey.from_private_bytes(seed)
        .public_key()
        .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    )
    return base64.b64encode(raw).decode()


def expected(pair: KeyPair, seed: bytes, did) -> dict:
    return {
        "did": did,
        "seed": base64.b64encode(seed).decode(),
        "public_key": public_b64(seed),
        "keys": [
            {
                "id": k.id,
                "alg": k.alg,
                "public_key": k.public_key,
                "private_key": base64.b64encode(k.private_key).decode(),
            }
            for k in pair.additional_keys
        ],
    }


def flip_last_byte(share: str) -> str:
    raw = bytearray(base64.b64decode(share[len(SHARE_PREFIX) :]))
    raw[-1] ^= 0x01
    return SHARE_PREFIX + base64.b64encode(bytes(raw)).decode()


def main() -> None:
    seed_pq = bytes(range(32))
    seed_plain = bytes(range(32, 64))
    seed_old = bytes(range(64, 96))
    did = "did:web:root.example"

    pq = keypair(seed_pq, did, True)
    pq_shares = split_identity(pq, threshold=2, shares=3)
    plain = keypair(seed_plain, None, False)
    plain_shares = split_identity(plain, threshold=3, shares=5)
    old_shares = [
        base64.b64encode(s).decode() for s in split_secret(seed_old, threshold=2, shares=3)
    ]

    cases = []
    for subset in ([0, 1], [1, 2], [2, 0], [0, 1, 2]):
        cases.append(
            {
                "name": f"post-quantum identity, shares {subset}",
                "function": "recover_identity",
                "input": {"shares": [pq_shares[i] for i in subset], "did": ""},
                "expected": expected(pq, seed_pq, did),
            }
        )
    cases.append(
        {
            "name": "identity without a DID or further keys, 3 of 5",
            "function": "recover_identity",
            "input": {"shares": [plain_shares[4], plain_shares[1], plain_shares[2]], "did": ""},
            "expected": expected(plain, seed_plain, None),
        }
    )
    cases.append(
        {
            "name": "DID given by the caller when the shares carry none",
            "function": "recover_identity",
            "input": {"shares": plain_shares[:3], "did": "did:web:named.example"},
            "expected": expected(plain, seed_plain, "did:web:named.example"),
        }
    )
    old = keypair(seed_old, None, False)
    cases.append(
        {
            "name": "shares from before the backup format (Ed25519 seed only)",
            "function": "recover_identity",
            "input": {"shares": old_shares[:2], "did": "did:web:old.example"},
            "expected": expected(old, seed_old, "did:web:old.example"),
        }
    )
    failures = {
        "too few shares": [pq_shares[0]],
        "two of five when three are needed": plain_shares[:2],
        "a damaged share": [pq_shares[0], flip_last_byte(pq_shares[1])],
        "shares from two different backups": [pq_shares[0], plain_shares[0], plain_shares[1]],
        "the same share twice": [pq_shares[0], pq_shares[0]],
        "new and old shares mixed": [pq_shares[0], old_shares[0]],
        "not base64": [pq_shares[0], SHARE_PREFIX + "%%%%"],
    }
    for name, shares in failures.items():
        cases.append(
            {
                "name": name,
                "function": "recover_identity",
                "input": {"shares": shares, "did": ""},
                "expected": {"error": True},
            }
        )
    cases.append(
        {
            "name": "a DID that does not match the shares",
            "function": "recover_identity",
            "input": {"shares": pq_shares[:2], "did": "did:web:someone-else.example"},
            "expected": {"error": True},
        }
    )

    vector = {
        "description": (
            "Identity recovery shares. A share is 'vouch-recovery-2:' + base64(set_id[8] | "
            "threshold[1] | index[1] | body). The bodies are the Shamir split over GF(2^8) "
            "(polynomial 0x11b) of SHA-256(J) | J, where J is the UTF-8 JSON "
            '{"v":2,"did"?:string,"seed":b64,"keys":[{"id","alg","public_key","private_key":b64}]}. '
            "Recovery checks that all shares share set_id and threshold, have distinct indices "
            "and are at least threshold in number, then checks the SHA-256. Plain base64 shares "
            "(index | 32-byte seed) are the earlier format and recover the Ed25519 seed only. "
            "public_key is the raw Ed25519 public key in base64. did null means none."
        ),
        "module": "vouch.recovery",
        "version": "2.0",
        "cases": cases,
    }
    out = os.path.join(os.path.dirname(__file__), "vector.json")
    with open(out, "w") as f:
        json.dump(vector, f, indent=2)
        f.write("\n")
    print(f"wrote {out} ({len(cases)} cases)")


if __name__ == "__main__":
    main()
