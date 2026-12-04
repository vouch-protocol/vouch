"""Write test-vectors/ed25519-strict/vector.json from the Python reference.

Run from the repository root:  python3 test-vectors/ed25519-strict/generate.py

Every implementation checks Ed25519 the way ed25519-dalek's verify_strict
does (the Rust core). A public key must be a canonical encoding (y < p) of a
point on the curve that is not of small order; a signature's R must be
canonical and not of small order, and its S below the group order L.

Nothing here is typed in by hand. The small-order points are found from the
curve (a point of order 8 is [L]P for a curve point P, and its multiples are
the rest), then written with every sign-bit and unreduced-y spelling. The
valid keys and signatures come from fixed seeds, so a re-run writes the same
file.
"""

import hashlib
import json
import os
import sys
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from vouch.crypto import data_integrity, ed25519_check as E, multikey
from vouch import credential as vc

HERE = os.path.dirname(os.path.abspath(__file__))
NOW = datetime(2026, 11, 29, 0, 0, 0, tzinfo=timezone.utc)
MESSAGE = b"Vouch Protocol strict Ed25519 vector"


def _enc(y: int, sign: int) -> bytes:
    return (y | (sign << 255)).to_bytes(32, "little")


def _seed(label: str) -> bytes:
    return hashlib.sha256(b"vouch ed25519-strict vector: " + label.encode()).digest()


def _public(sk: Ed25519PrivateKey) -> bytes:
    return E.raw_public_key(sk.public_key())


def _order(encoded: bytes) -> int:
    y = int.from_bytes(encoded, "little") & ((1 << 255) - 1)
    y %= E.P
    x = E._x_for(y, encoded[31] >> 7)
    point = (x if x is not None else 0, y)
    for order in (1, 2, 4, 8):
        if E._mul(order, point) == E._IDENTITY:
            return order
    raise AssertionError("not a small-order point")


def public_keys():
    cases = []
    for encoded in sorted(E.small_order_encodings()):
        y = int.from_bytes(encoded, "little") & ((1 << 255) - 1)
        cases.append(
            {
                "name": f"small_order_{_order(encoded)}_{encoded.hex()[:8]}_{encoded.hex()[-2:]}",
                "hex": encoded.hex(),
                "valid": False,
                "reason": "non-canonical" if y >= E.P else "small-order",
            }
        )
    seen = {c["hex"] for c in cases}
    # Every unreduced y (p <= y < 2^255), with both sign bits.
    for y in range(E.P, 1 << 255):
        for sign in (0, 1):
            encoded = _enc(y, sign)
            if encoded.hex() in seen:
                continue
            cases.append(
                {
                    "name": f"non_canonical_y_p_plus_{y - E.P}_sign_{sign}",
                    "hex": encoded.hex(),
                    "valid": False,
                    "reason": "non-canonical",
                }
            )
    # Points that are not on the curve: the first few y with no x.
    found = 0
    y = 2
    while found < 4:
        if E._x_for(y, 0) is None:
            cases.append(
                {
                    "name": f"not_on_curve_y_{y}",
                    "hex": _enc(y, 0).hex(),
                    "valid": False,
                    "reason": "not-on-curve",
                }
            )
            found += 1
        y += 1
    for label in ("a", "b", "c"):
        raw = _public(Ed25519PrivateKey.from_private_bytes(_seed(label)))
        cases.append({"name": f"valid_key_{label}", "hex": raw.hex(), "valid": True})
    # RFC 8032 section 7.1, test 1 (the seed is from the RFC; the key is computed).
    rfc_seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    rfc_key = _public(Ed25519PrivateKey.from_private_bytes(rfc_seed))
    cases.append({"name": "valid_key_rfc8032_test1", "hex": rfc_key.hex(), "valid": True})
    for case in cases:
        if case["valid"]:
            E.check_public_key(bytes.fromhex(case["hex"]))
        else:
            try:
                E.check_public_key(bytes.fromhex(case["hex"]))
            except E.WeakKeyError:
                pass
            else:
                raise AssertionError(case["name"])
    return cases


def signatures():
    cases = []
    sk = Ed25519PrivateKey.from_private_bytes(_seed("signer"))
    pk = _public(sk)
    good = sk.sign(MESSAGE)
    cases.append(
        {
            "name": "valid_signature",
            "publicKey": pk.hex(),
            "message": MESSAGE.hex(),
            "signature": good.hex(),
            "valid": True,
        }
    )
    s = int.from_bytes(good[32:], "little")
    cases.append(
        {
            "name": "s_plus_l",
            "publicKey": pk.hex(),
            "message": MESSAGE.hex(),
            "signature": (good[:32] + (s + E.L).to_bytes(32, "little")).hex(),
            "valid": False,
        }
    )
    identity = (1).to_bytes(32, "little")
    # R = identity and S = 0: under a small-order key this satisfies the
    # unbatched equation [S]B = R + [k]A for every message, so a lax verifier
    # accepts it. Each one must be refused.
    for encoded in sorted(E.small_order_encodings()):
        for r in (identity, encoded):
            cases.append(
                {
                    "name": f"forgery_key_{encoded.hex()[:8]}_{encoded.hex()[-2:]}_r_{r.hex()[:8]}",
                    "publicKey": encoded.hex(),
                    "message": MESSAGE.hex(),
                    "signature": (r + bytes(32)).hex(),
                    "valid": False,
                }
            )
    # A small-order R under a real key.
    for r in sorted(E.small_order_encodings()):
        cases.append(
            {
                "name": f"small_order_r_{r.hex()[:8]}_{r.hex()[-2:]}",
                "publicKey": pk.hex(),
                "message": MESSAGE.hex(),
                "signature": (r + good[32:]).hex(),
                "valid": False,
            }
        )
    return cases


def credentials():
    """did:key credentials whose key is a small-order point, with the
    R = identity, S = 0 forgery as the proof. Every verifier refuses them."""
    cases = []
    proof_value = "z" + multikey._b58encode((1).to_bytes(32, "little") + bytes(32))
    for encoded in [(1).to_bytes(32, "little"), bytes(32), (E.P - 1).to_bytes(32, "little")]:
        did = "did:key:" + multikey.encode_ed25519_public(encoded)
        credential = vc.build_vouch_credential(
            did,
            {"action": "read", "target": "users", "resource": "https://api.example.com/v1/users"},
            credential_id="urn:uuid:00000000-0000-4000-8000-0000000000aa",
            valid_from=NOW - timedelta(seconds=60),
            valid_seconds=300,
        )
        credential["proof"] = {
            "type": data_integrity.PROOF_TYPE,
            "cryptosuite": data_integrity.CRYPTOSUITE_ID,
            "created": "2026-11-28T23:59:00Z",
            "verificationMethod": did + "#" + did.split(":")[-1],
            "proofPurpose": "assertionMethod",
            "proofValue": proof_value,
        }
        cases.append(
            {
                "name": f"small_order_did_key_{encoded.hex()[:8]}",
                "now": "2026-11-29T00:00:00Z",
                "credential": credential,
                "valid": False,
            }
        )
    return cases


def main() -> None:
    vector = {
        "description": (
            "Strict Ed25519 (ed25519-dalek verify_strict). publicKeys: each 32-byte "
            "encoding must be accepted (valid true) or refused when decoded as a public "
            "key: small-order points with every sign-bit and unreduced spelling, every "
            "unreduced y (p <= y < 2^255), points off the curve. signatures: verify "
            "signature over message under publicKey; R = identity and small-order "
            "forgeries and S >= L must be refused. credentials: did:key credentials whose "
            "key is a small-order point; a verifier given no key resolves the did:key "
            "and must refuse them. All values are computed by generate.py."
        ),
        "version": "1.0",
        "spec": "Specification 7 (strict Ed25519, matching the Rust core)",
        "p": str(E.P),
        "l": str(E.L),
        "publicKeys": public_keys(),
        "signatures": signatures(),
        "credentials": credentials(),
    }
    path = os.path.join(HERE, "vector.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(vector, f, indent=2)
        f.write("\n")
    print(
        f"wrote {path}: {len(vector['publicKeys'])} keys, "
        f"{len(vector['signatures'])} signatures, {len(vector['credentials'])} credentials"
    )


if __name__ == "__main__":
    main()
