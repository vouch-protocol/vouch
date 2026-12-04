"""Write test-vectors/recovery/vector.json from the Python reference (vouch.identity.recovery).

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
from vouch.crypto.jcs import canonicalize  # noqa: E402
from vouch.identity.recovery import SHARE_PREFIX, _did_key_of, split_identity, split_secret  # noqa: E402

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
        "did": did or _did_key_of(seed),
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


def craft(body: bytes, threshold: int = 2, shares: int = 3, set_id: bytes = b"\x11" * 8) -> list:
    """Shares over any body J, with a valid check value, as a splitter would make them."""
    import hashlib

    pieces = split_secret(hashlib.sha256(body).digest() + body, threshold=threshold, shares=shares)
    return [
        SHARE_PREFIX + base64.b64encode(set_id + bytes([threshold]) + p).decode() for p in pieces
    ]


def with_header(share: str, threshold=None, index=None) -> str:
    raw = bytearray(base64.b64decode(share[len(SHARE_PREFIX) :]))
    if threshold is not None:
        raw[8] = threshold
    if index is not None:
        raw[9] = index
    return SHARE_PREFIX + base64.b64encode(bytes(raw)).decode()


ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def non_canonical(share: str) -> str:
    """The same bytes, written with a non-zero bit in the padding position."""
    body = share[len(SHARE_PREFIX) :]
    if not body.endswith("="):
        raise SystemExit("pick a share whose base64 ends in padding")
    data = body.rstrip("=")
    last = ALPHABET.index(data[-1])
    changed = data[:-1] + ALPHABET[last + 1] + body[len(data) :]
    assert base64.b64decode(changed) == base64.b64decode(body)
    return SHARE_PREFIX + changed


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
    # A forged share at index 0 would be taken as the secret itself. It
    # carries an attacker's chosen backup (a different seed for the same DID)
    # with a valid check value, so it must be refused for its index alone.
    import hashlib

    honest = bytearray(base64.b64decode(pq_shares[1][len(SHARE_PREFIX) :]))
    forged_backup = canonicalize(
        {"v": 2, "did": did, "seed": base64.b64encode(b"\xaa" * 32).decode(), "keys": []}
    )
    forged_data = hashlib.sha256(forged_backup).digest() + forged_backup
    forged = bytes(honest[:9]) + bytes([0]) + forged_data
    forged = forged + b" " * max(0, len(honest) - len(forged))
    forged_share = SHARE_PREFIX + base64.b64encode(forged).decode()

    good_body = canonicalize({"v": 2, "seed": base64.b64encode(seed_plain).decode(), "keys": []})
    crafted_ok = craft(good_body)
    # Make sure the first crafted share ends in base64 padding.
    while not crafted_ok[0].endswith("="):
        crafted_ok = craft(good_body + b"")
    cases.append(
        {
            "name": "shares with spaces and line breaks around them",
            "function": "recover_identity",
            "input": {
                "shares": ["  " + crafted_ok[0] + "\n", "\t" + crafted_ok[2] + "\r\n"],
                "did": "",
            },
            "expected": expected(plain, seed_plain, None),
        }
    )

    def crafted(text: str) -> list:
        return craft(text.encode())[:2]

    seed_text = base64.b64encode(seed_plain).decode()
    failures = {
        "too few shares": [pq_shares[0]],
        "a forged share at index 0": [pq_shares[0], forged_share],
        "index 0 in earlier-format shares": [
            old_shares[0],
            base64.b64encode(b"\x00" + bytes(32)).decode(),
        ],
        "a threshold header of 1": [with_header(s, threshold=1) for s in crafted_ok[:2]],
        "a line break inside a share": [
            crafted_ok[0][:40] + "\n" + crafted_ok[0][40:],
            crafted_ok[1],
        ],
        "non-canonical base64 (trailing bits)": [non_canonical(crafted_ok[0]), crafted_ok[1]],
        "backup not in canonical form (a space)": crafted(
            '{"keys":[], "seed":"' + seed_text + '","v":2}'
        ),
        "backup with members out of order": crafted('{"v":2,"seed":"' + seed_text + '","keys":[]}'),
        "backup with v written as 2.0": crafted('{"keys":[],"seed":"' + seed_text + '","v":2.0}'),
        "backup with v as a string": crafted('{"keys":[],"seed":"' + seed_text + '","v":"2"}'),
        "backup with a member in capitals": crafted('{"Keys":[],"seed":"' + seed_text + '","v":2}'),
        "backup with a DID of null": crafted(
            '{"did":null,"keys":[],"seed":"' + seed_text + '","v":2}'
        ),
        "backup with an empty DID": crafted(
            '{"did":"","keys":[],"seed":"' + seed_text + '","v":2}'
        ),
        "backup with an unknown member": crafted(
            '{"keys":[],"note":"x","seed":"' + seed_text + '","v":2}'
        ),
        "backup with a lone surrogate in the DID": crafted(
            '{"did":"did:web:x\\ud800y","keys":[],"seed":"' + seed_text + '","v":2}'
        ),
        "backup that is not UTF-8": [
            s
            for s in craft(
                b'{"did":"did:web:\xff","keys":[],"seed":"' + seed_text.encode() + b'","v":2}'
            )[:2]
        ],
        "backup with the same key twice": crafted(
            canonicalize(
                {
                    "v": 2,
                    "seed": seed_text,
                    "keys": [
                        {"id": "#key-3", "alg": "X-1", "public_key": "z1", "private_key": "AAAA"},
                        {"id": "#key-4", "alg": "X-1", "public_key": "z2", "private_key": "AAAA"},
                    ],
                }
            ).decode()
        ),
        "two of five when three are needed": plain_shares[:2],
        "a damaged share": [pq_shares[0], flip_last_byte(pq_shares[1])],
        "shares from two different backups": [pq_shares[0], plain_shares[0], plain_shares[1]],
        "the same share twice": [pq_shares[0], pq_shares[0]],
        "new and old shares mixed": [pq_shares[0], old_shares[0]],
        "shares from before the backup format, with no DID": old_shares[:2],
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
            "Rules: spaces, tabs and line breaks around a share are trimmed; base64 must be "
            "standard, padded and canonical; the threshold must be at least 2 and no index may "
            "be 0; all shares share set_id and threshold, have distinct indices and are at "
            "least threshold in number; the SHA-256 must match; J must be valid UTF-8, exactly "
            "its own JCS (RFC 8785) form, with members v (the integer 2), seed, keys and an "
            "optional non-empty did, and each key row exactly id, alg, public_key, private_key "
            "(strings); no slot or algorithm repeats. Plain base64 shares (index | 32-byte seed) "
            "are the earlier format: they recover the Ed25519 seed only and need the DID from "
            "the caller. For vouch-recovery-2 shares with no DID in the shares or from the "
            "caller, the identity is the did:key of its Ed25519 key. public_key is the raw "
            "Ed25519 public key in base64."
        ),
        "module": "vouch.identity.recovery",
        "version": "2.2",
        "cases": cases,
    }
    out = os.path.join(os.path.dirname(__file__), "vector.json")
    with open(out, "w") as f:
        json.dump(vector, f, indent=2)
        f.write("\n")
    print(f"wrote {out} ({len(cases)} cases)")


if __name__ == "__main__":
    main()
