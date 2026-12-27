"""In a grant, * is an ordinary character.

delegate refuses a * in a grant's resource and prints what to grant instead
(test-vectors/grant-star). A grant with a * made some other way still covers
only its own text, and a refusal under it says why.
"""

import json
from pathlib import Path

import pytest

import vouch
from vouch import AgentIdentity, Signer
from vouch.delegation.grants import GRANT_STAR
from vouch.identity.root_of_trust import generate_did_key_identity

VECTOR = json.loads(
    (Path(__file__).resolve().parent.parent / "test-vectors/grant-star/vector.json").read_text(
        encoding="utf-8"
    )
)
CASES = VECTOR["cases"]


def _pair():
    return tuple(Signer.from_keypair(generate_did_key_identity()) for _ in range(2))


def test_the_vector_refuses_some_and_grants_some():
    assert any("error" in c["expect"] for c in CASES)
    assert any(c["expect"].get("granted") for c in CASES)
    assert all(c["expect"]["error"].startswith(GRANT_STAR) for c in CASES if "error" in c["expect"])


@pytest.mark.parametrize("case", CASES, ids=[c["resource"] for c in CASES])
def test_delegate_plays_the_vector(case):
    boss, worker = _pair()
    for make in (
        lambda: vouch.delegate(
            action="read", target="files", resource=case["resource"], to=worker.did, signer=boss
        ),
        lambda: AgentIdentity(persist=False).delegate(
            action="read", target="files", resource=case["resource"], to=worker.did
        ),
    ):
        if "error" in case["expect"]:
            with pytest.raises(ValueError) as refused:
                make()
            assert str(refused.value) == case["expect"]["error"]
        else:
            grant = make()
            assert grant["credentialSubject"]["intent"]["resource"] == case["resource"]


def test_the_refusal_names_what_to_grant():
    boss, worker = _pair()
    with pytest.raises(ValueError) as refused:
        vouch.delegate(
            action="read", target="files", resource="reports/**", to=worker.did, signer=boss
        )
    assert "wildcards belong in policy rules" in str(refused.value)
    assert 'grant "reports"' in str(refused.value)


def test_a_sub_grant_with_a_star_is_refused_too():
    boss, mid = _pair()
    _, worker = _pair()
    grant = vouch.delegate(
        action="read", target="files", resource="reports", to=mid.did, signer=boss
    )
    with pytest.raises(ValueError, match="wildcards belong in policy rules"):
        vouch.delegate(
            action="read",
            target="files",
            resource="reports/*",
            to=worker.did,
            signer=mid,
            parent_credential=grant,
        )


@pytest.mark.parametrize("granted", ["reports/**", "reports/*", "**", "*"])
def test_a_star_grant_made_by_hand_covers_nothing_under_it_and_says_why(granted):
    boss, worker = _pair()
    # Signed directly, as an older release or another tool could have made it.
    grant = boss.sign(
        intent={"action": "read", "target": "files", "resource": granted, "delegatee": worker.did}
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
