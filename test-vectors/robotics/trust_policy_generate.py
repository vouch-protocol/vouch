"""Generate the handshake trust-policy vector (trust_policy_vector.json).

Each case is a peer DID, the policy's trusted names, and whether the Python
reference TrustPolicy trusts the peer. A did:web with path segments is trusted
only when the policy names that path; a bare domain entry trusts the bare
domain alone.

Run from the repository root:

    python test-vectors/robotics/trust_policy_generate.py
"""

import json
import pathlib

from vouch.profiles.robotics.handshake import TrustPolicy

SCID = "QmUy89VrfryQ254CeHZzQfmcKqByPoKNGqYykP3SeXuegQ"
DOMAIN = ["partner.example.com"]

CASES = [
    ("bare did:web on a bare entry", "did:web:partner.example.com", DOMAIN),
    ("path did:web on a bare entry", "did:web:partner.example.com:evil", DOMAIN),
    ("deep path did:web on a bare entry", "did:web:partner.example.com:a:b", DOMAIN),
    (
        "path did:web on its own entry",
        "did:web:partner.example.com:agents",
        ["partner.example.com:agents"],
    ),
    (
        "other path on a path entry",
        "did:web:partner.example.com:evil",
        ["partner.example.com:agents"],
    ),
    ("bare did:web on a path entry", "did:web:partner.example.com", ["partner.example.com:agents"]),
    (
        "longer path on a path entry",
        "did:web:partner.example.com:agents:x",
        ["partner.example.com:agents"],
    ),
    ("trailing empty segment", "did:web:partner.example.com:", DOMAIN),
    (
        "empty middle segment",
        "did:web:partner.example.com::agents",
        ["partner.example.com::agents"],
    ),
    ("empty domain", "did:web:", [""]),
    ("other domain", "did:web:other.example.com", DOMAIN),
    ("suffix lookalike", "did:web:partner.example.com.evil.example", DOMAIN),
    ("did:key is never named", "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK", DOMAIN),
    ("bare did:webvh on a bare entry", f"did:webvh:{SCID}:partner.example.com", DOMAIN),
    ("path did:webvh on a bare entry", f"did:webvh:{SCID}:partner.example.com:evil", DOMAIN),
    (
        "path did:webvh on its own entry",
        f"did:webvh:{SCID}:partner.example.com:agents",
        ["partner.example.com:agents"],
    ),
    ("did:webvh host is lower-cased", f"did:webvh:{SCID}:Partner.Example.com", DOMAIN),
]


def main() -> None:
    cases = [
        {
            "name": name,
            "did": did,
            "trustedDomains": domains,
            "trusted": TrustPolicy(trusted_domains=set(domains)).is_trusted(did),
        }
        for name, did, domains in CASES
    ]
    out = {
        "description": (
            "Handshake TrustPolicy: a did:web or did:webvh peer is trusted when its "
            "domain plus path (colon-joined) is a trusted name. A bare entry trusts "
            "the bare domain only."
        ),
        "cases": cases,
    }
    path = pathlib.Path(__file__).with_name("trust_policy_vector.json")
    path.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
