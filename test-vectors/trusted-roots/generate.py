"""Write test-vectors/trusted-roots/vector.json from the Python reference.

Run from the repository root:  python3 test-vectors/trusted-roots/generate.py

A verifier that is handed a delegation chain needs trusted starting points
(trusted roots). People write them in short forms: a bare domain such as
``example.com`` means ``did:web:example.com``, and ``example.com:8443`` means
``did:web:example.com%3A8443``. Every language must read each spelling the
same way, or a root one verifier trusts would be refused (or, worse, accepted)
by another.

Each entry in ``roots`` is a spelling and the DID it names, or null when the
spelling must be refused (an IP literal, a name that is not punycode, a
trailing dot, a bad port, a path, whitespace, a DID with an empty part).
``trusted`` lists every (root, issuer) pair where a chain whose first issuer is
``issuers[issuer]`` starts at a trusted root when the caller trusts
``roots[root]``: exactly when the issuer equals the normalized root, character
for character. The answers are computed by ``vouch.trusted_roots.normalize_root``.
"""

import json
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat  # noqa: E402

from vouch import multikey  # noqa: E402
from vouch.trusted_roots import TrustedRootError, normalize_root  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "vector.json")


def _did_key() -> str:
    seed = bytes([0x11] * 32)
    pub = Ed25519PrivateKey.from_private_bytes(seed).public_key()
    return "did:key:" + multikey.encode_ed25519_public(
        pub.public_bytes(Encoding.Raw, PublicFormat.Raw)
    )


DID_A = _did_key()

ROOTS = [
    "example.com",
    "Example.com",
    "EXAMPLE.COM",
    "example.com.",
    "example.com:8443",
    "example.com%3A8443",
    "example.com:8443:users",
    "example.com:users",
    "sub.example.com",
    "xn--bcher-kva.example",
    "bücher.example",
    "localhost",
    "127.0.0.1",
    "[::1]",
    "example.com/users",
    "https://example.com",
    "*.example.com",
    "example_com",
    "-example.com",
    "example-.com",
    "a" * 64 + ".com",
    "example.com:0",
    "example.com:65536",
    "example.com:443",
    "example.com:65535",
    "example.com:1",
    "example.com:08443",
    "example.com:8443:..",
    "example.com:",
    ":8443",
    "did:web:example.com",
    "did:web:Example.com",
    "did:web:example.com%3A8443",
    "did:web:example.com%3a8443",
    "did:web:example.com:users",
    "did:web:example.com:users:alice",
    "did:web:example.com::users",
    "did:web:example.com:..",
    "did:web:example.com:%2e%2e",
    "did:web:example.com:us%20ers",
    "did:web:",
    "did:web:example.com%3A08443",
    "did:web:example.com%3A0",
    "did:web:127.0.0.1",
    "did:web:例え.jp",
    "did:web:xn--r8jz45g.jp",
    "did:key:" + DID_A[8:],
    DID_A,
    "did:example:123",
    "did::x",
    "did:web",
    " example.com",
    "example.com ",
    "",
    "did:web:example.com\n",
    "example.com​",
    "example.com\t",
]
ISSUERS = [
    "did:web:example.com",
    "did:web:Example.com",
    "did:web:EXAMPLE.COM",
    "did:web:example.com.",
    "did:web:example.com%3A8443",
    "did:web:example.com%3a8443",
    "did:web:example.com:8443",
    "did:web:example.com%3A8443:users",
    "did:web:example.com:users",
    "did:web:example.com%3A443",
    "did:web:sub.example.com",
    "did:web:xn--bcher-kva.example",
    "did:web:bücher.example",
    "did:web:localhost",
    "did:web:127.0.0.1",
    DID_A,
    "did:example:123",
    "did:web:example.com:users:alice",
    "did:web:example.com%3A08443",
    "did:web:xn--r8jz45g.jp",
    "did:web:例え.jp",
    "did:web:example.com%3A65535",
    "did:web:example.com%3A1",
]


def _normalized(value: str):
    try:
        return normalize_root(value)
    except TrustedRootError:
        return None


def build() -> dict:
    roots = [{"input": r, "normalized": _normalized(r)} for r in ROOTS]
    trusted = [
        [i, j]
        for i, root in enumerate(roots)
        for j, issuer in enumerate(ISSUERS)
        if root["normalized"] is not None and root["normalized"] == issuer
    ]
    return {
        "description": (
            "Trusted-root spellings and the DID each one names (null: refused). A chain whose "
            "first issuer is issuers[j] starts at a trusted root when the caller trusts "
            "roots[i] exactly for the pairs [i, j] in `trusted`: the issuer equals the "
            "normalized root, character for character (no case folding, %3A and %3a differ). "
            "An empty list of roots trusts nobody."
        ),
        "spec": "Specification 9.3 (step 4), contract D25 and D35",
        "version": "1.0",
        "roots": roots,
        "issuers": ISSUERS,
        "trusted": trusted,
    }


def render() -> str:
    return json.dumps(build(), indent=2, ensure_ascii=True) + "\n"


if __name__ == "__main__":
    with open(OUT, "w", encoding="utf-8") as f:
        f.write(render())
    print("wrote test-vectors/trusted-roots/vector.json")
