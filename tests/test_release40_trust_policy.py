"""The handshake TrustPolicy matches a did:web path exactly.

did:web:partner.example.com:evil used to pass a policy that trusts
"partner.example.com", because only the first segment was compared. A did:web
with path segments now matches only when the policy names that path.
"""

import json
import pathlib

import pytest

from vouch.profiles.robotics.handshake import TrustPolicy

VECTOR = json.loads(
    (
        pathlib.Path(__file__).resolve().parent.parent
        / "test-vectors"
        / "robotics"
        / "trust_policy_vector.json"
    ).read_text(encoding="utf-8")
)


@pytest.mark.parametrize("case", VECTOR["cases"], ids=lambda c: c["name"])
def test_trust_policy_vector(case):
    policy = TrustPolicy(trusted_domains=set(case["trustedDomains"]))
    assert policy.is_trusted(case["did"]) is case["trusted"]


def test_a_path_under_a_trusted_domain_is_not_trusted():
    policy = TrustPolicy(trusted_domains={"partner.example.com"})
    assert policy.is_trusted("did:web:partner.example.com")
    assert not policy.is_trusted("did:web:partner.example.com:evil")


def test_open_cooperation_still_trusts_everyone():
    assert TrustPolicy(accept_unknown=True).is_trusted("did:web:partner.example.com:evil")
