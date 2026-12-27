"""In a grant, * is an ordinary character. A refusal says so."""

import pytest

import vouch
from vouch import Signer
from vouch.identity.root_of_trust import generate_did_key_identity


def _pair():
    return tuple(Signer.from_keypair(generate_did_key_identity()) for _ in range(2))


@pytest.mark.parametrize("granted", ["reports/**", "reports/*", "**", "*"])
def test_a_star_grant_covers_nothing_under_it_and_says_why(granted):
    boss, worker = _pair()
    grant = vouch.delegate(
        action="read", target="files", resource=granted, to=worker.did, signer=boss
    )
    with pytest.raises(Exception) as refused:
        worker.sign(
            intent={"action": "read", "target": "files", "resource": "reports/q3"},
            parent_credential=grant,
        )
    assert "In a grant, * is an ordinary character" in str(refused.value)


def test_a_plain_refusal_says_nothing_about_stars():
    boss, worker = _pair()
    grant = vouch.delegate(
        action="read", target="files", resource="reports", to=worker.did, signer=boss
    )
    with pytest.raises(Exception) as refused:
        worker.sign(
            intent={"action": "read", "target": "files", "resource": "payroll"},
            parent_credential=grant,
        )
    assert "ordinary character" not in str(refused.value)
