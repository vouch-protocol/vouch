"""Every signed object refuses a lifetime of zero or less, or a non-integer.

A credential, grant, status list, voucher or lease with no lifetime at all is
born expired. Signing one is a caller mistake, so the builders refuse it
before anything is signed.
"""

import ast
import pathlib

import pytest

from vouch import Signer
from vouch.status import authority as authority_state, list as status_list
from vouch.profiles import budgets as budget
from vouch.identity import root_of_trust
from vouch import credential as vc
from vouch._lifetime import INVALID_VALID_SECONDS
from vouch.keys import generate_identity
from vouch.profiles.robotics import access, consent, identity

BAD = [0, -1, -3600, 1.5, True, "60"]

_KEY = generate_identity(domain="example.com")
_SIGNER = Signer(private_key=_KEY.private_key_jwk, did=_KEY.did)
_INTENT = {"action": "read", "target": "t", "resource": "r"}

BUILDERS = {
    "authority_state.build": lambda v: authority_state.build_authority_state(
        _KEY.did, 1, valid_seconds=v
    ),
    "authority_state.sign": lambda v: authority_state.sign_authority_state(
        _SIGNER, 1, valid_seconds=v
    ),
    "budget": lambda v: budget.build_budget_credential(
        _SIGNER, subject_did=_KEY.did, currency="USD", daily=1.0, valid_seconds=v
    ),
    "vc.credential": lambda v: vc.build_vouch_credential(_KEY.did, _INTENT, valid_seconds=v),
    "vc.session_voucher": lambda v: vc.build_session_voucher(
        _KEY.did,
        [_KEY.did],
        decay_lambda=0.1,
        initial_trust=1.0,
        max_ttl_seconds=60,
        scope=["read"],
        valid_seconds=v,
    ),
    "status_list": lambda v: status_list.build_status_list_credential(
        issuer_did=_KEY.did,
        status_list=status_list.StatusList(status_list_id="https://example.com/sl"),
        valid_seconds=v,
    ),
    "root_of_trust": lambda v: root_of_trust.build_root_of_trust(
        _SIGNER, name="root", valid_seconds=v
    ),
    "robotics.access_grant": lambda v: access.build_access_grant(
        _SIGNER, robot_did=_KEY.did, resource="door", operations=["open"], valid_seconds=v
    ),
    "robotics.consent_token": lambda v: consent.build_consent_token(
        _SIGNER,
        bystander_did=_KEY.did,
        capture_hash="sha256:" + "0" * 64,
        robot_did=_KEY.did,
        valid_seconds=v,
    ),
    "robotics.identity": lambda v: identity.mint_robot_identity(
        _SIGNER, identity.SoftwareRootOfTrust(), make="m", model="x", serial="1", valid_seconds=v
    ),
}


@pytest.mark.parametrize("name", sorted(BUILDERS))
@pytest.mark.parametrize("bad", BAD, ids=repr)
def test_builder_refuses_a_bad_lifetime(name, bad):
    with pytest.raises(ValueError, match=INVALID_VALID_SECONDS):
        BUILDERS[name](bad)


@pytest.mark.parametrize("name", sorted(BUILDERS))
def test_builder_still_signs_one_second(name):
    assert BUILDERS[name](1)


def _uses_lifetime_unchecked(func: ast.FunctionDef) -> bool:
    src = ast.unparse(func)
    if "timedelta(seconds=valid_seconds)" not in src:
        return False
    names = [a.arg for a in func.args.args + func.args.kwonlyargs]
    if "valid_seconds" not in names:
        return False
    return "check_valid_seconds(valid_seconds)" not in src and "valid_seconds <= 0" not in src


def test_every_builder_that_turns_a_lifetime_into_an_expiry_checks_it():
    root = pathlib.Path(__file__).resolve().parent.parent / "vouch"
    unchecked = []
    for path in root.rglob("*.py"):
        if "pro" in path.relative_to(root).parts[:1]:
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) and _uses_lifetime_unchecked(node):
                unchecked.append(f"{path.relative_to(root)}:{node.name}")
    assert unchecked == []
