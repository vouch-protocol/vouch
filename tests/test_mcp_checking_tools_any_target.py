"""The MCP signer's checking tools answer for a credential of any target.

The signer's policy may name its own target and rules. They say what the
signer may sign. The verify tool and the status tools answer whether a
credential is genuine and still good, whatever it is for, so a credential
or a grant for another target still verifies there. A caller who wants the
target checked passes expected_target, and that still refuses a mismatch.
"""

import json
import os

import pytest

pytest.importorskip("mcp", reason="the MCP signer needs the MCP SDK (Python 3.10 or later)")

from vouch import Signer, generate_identity  # noqa: E402

#: The signer's own DID while a test runs.
OWN = []

NOT_REVOCABLE = "NOT REVOCABLE: it verified, but it has no credentialStatus entry to look up."


def _verdict(notary, said: str) -> str:
    """The tool's answer without its "What to do" line."""
    return said.split(f"\n{notary.HELP_PREFIX}")[0]


@pytest.fixture()
def notary(monkeypatch):
    from vouch.autosign import reset_default_signer
    from vouch.servers import mcp_signer

    own = generate_identity()
    monkeypatch.setenv("VOUCH_KEY", own.private_key_jwk)
    monkeypatch.setenv("VOUCH_DID", own.did)
    monkeypatch.setattr(mcp_signer, "_STATE_DIR", None)
    reset_default_signer()
    OWN.append(own.did)
    yield mcp_signer
    OWN.clear()
    mcp_signer._use_policy(None)
    mcp_signer._policy_cache.clear()
    for name in ("VOUCH_KEY", "VOUCH_DID"):
        os.environ.pop(name, None)
    reset_default_signer()


def _signer():
    kp = generate_identity()
    return Signer(private_key=kp.private_key_jwk, did=kp.did)


def _policy_for_files(notary, issuer_did):
    """A signer policy that names its own target, with rules for the signer
    that allow a read here and a charge on billing."""
    notary._use_policy(
        {
            "version": 1,
            "target": "files",
            "trust": {"issuers": [issuer_did]},
            "checks": {"revocation": False},
            "rules": [
                {
                    "did": OWN[0],
                    "allow": [
                        {"action": "read", "resource": "reports/**"},
                        {"action": "charge", "target": "billing", "resource": "inv/**"},
                    ],
                }
            ],
        }
    )


def test_its_own_credential_for_another_target_verifies(notary):
    boss = _signer()
    _policy_for_files(notary, boss.did)
    signed = notary.sign(action="charge", target="billing", resource="inv/1")
    assert "proof" in json.loads(signed)
    assert notary.verify(signed).startswith("VERIFIED\n")
    assert _verdict(notary, notary.check_revocation(signed)) == NOT_REVOCABLE


def test_a_trusted_issuers_credential_for_another_target_verifies(notary):
    boss = _signer()
    _policy_for_files(notary, boss.did)
    call = json.dumps(
        boss.sign(intent={"action": "read", "target": "crm", "resource": "c/1"}, valid_seconds=60)
    )
    out = notary.verify(call)
    assert out.startswith("VERIFIED\n")
    assert "  target:   crm" in out
    assert _verdict(notary, notary.check_revocation(call)) == NOT_REVOCABLE


def test_a_grant_for_another_target_verifies(notary):
    boss = _signer()
    _policy_for_files(notary, boss.did)
    intent = {
        "action": "charge",
        "target": "billing",
        "resource": "inv/",
        "delegatee": OWN[0],
    }
    grant = json.dumps(boss.sign(intent=intent, valid_seconds=600))
    assert notary.verify(grant).startswith("VERIFIED\n")
    assert _verdict(notary, notary.check_revocation(grant)) == NOT_REVOCABLE


def test_expected_target_still_decides(notary):
    boss = _signer()
    _policy_for_files(notary, boss.did)
    call = json.dumps(
        boss.sign(
            intent={"action": "read", "target": "billing", "resource": "inv/1"}, valid_seconds=60
        )
    )
    assert _verdict(notary, notary.verify(call, expected_target="files")) == (
        "REJECTED: intent.target is not the expected target"
    )
    assert notary.verify(call, expected_target="billing").startswith("VERIFIED\n")


def test_a_forged_credential_for_another_target_is_still_rejected(notary):
    boss = _signer()
    _policy_for_files(notary, boss.did)
    cred = boss.sign(
        intent={"action": "read", "target": "crm", "resource": "c/1"}, valid_seconds=60
    )
    cred["credentialSubject"]["intent"]["resource"] = "c/2"
    text = json.dumps(cred)
    assert notary.verify(text).startswith("REJECTED")
    assert notary.check_revocation(text).startswith("INVALID")


def test_an_untrusted_issuer_for_another_target_is_still_refused(notary):
    boss, stranger = _signer(), _signer()
    _policy_for_files(notary, boss.did)
    call = json.dumps(
        stranger.sign(
            intent={"action": "read", "target": "crm", "resource": "c/1"}, valid_seconds=60
        )
    )
    assert notary.verify(call).startswith("UNTRUSTED ISSUER: ")
    assert notary.check_revocation(call).startswith("UNTRUSTED ISSUER")
