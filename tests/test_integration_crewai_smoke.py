"""Smoke tests for vouch.integrations.crewai (pip install "vouch-protocol[crewai]")."""

from vouch import Signer, Verifier, generate_identity


def test_package_exports():
    from vouch.integrations import crewai as vouch_crewai

    for name in ("sign_tools", "signed", "autosign", "sign_intent", "current_credential"):
        assert callable(getattr(vouch_crewai, name)), name


def test_protected_function_issues_a_verifying_credential():
    from vouch.integrations.crewai import sign_tools

    kp = generate_identity()
    signer = Signer(private_key=kp.private_key_jwk, did=kp.did)
    seen = []

    def charge_invoice(invoice_id: str, amount: float) -> str:
        return "charged"

    [charge] = sign_tools([charge_invoice], signer=signer, on_signed=seen.append)
    assert charge("42", 10.0) == "charged"

    cred = seen[0]
    assert cred["proof"]["cryptosuite"] == "eddsa-jcs-2022"
    assert cred["credentialSubject"]["intent"]["resource"] == "42"
    ok, _ = Verifier.verify(cred, signer.get_public_key_multikey())
    assert ok is True
    # Edited after signing: refused.
    cred["credentialSubject"]["intent"]["action"] = "delete"
    assert Verifier.verify(cred, signer.get_public_key_multikey())[0] is False
