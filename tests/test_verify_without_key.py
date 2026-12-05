"""
A verdict of "valid" means a signature was checked.

Verifying a credential without handing over a public key must never give a
positive verdict on structure and dates alone. Either the issuer's key can be
established and the proof is checked against it, or the answer is "not valid".
A ``did:key`` carries its key inside the DID, so that works offline; a
``did:web`` issuer's key is read from its DID document (the document is
fetched, and the key must be one the document lists for assertions). With the
network switched off, as here, a did:web issuer cannot be resolved, so its
credential is refused.

The same rule holds for every entry point that takes an optional key: the
command line, the static ``Verifier.verify``, and the integrations that pass
their own optional key through to it.
"""

import asyncio
import base64
import copy
import json
import socket
from datetime import datetime, timedelta, timezone
from typing import Any, Dict

import pytest

from vouch import Signer, Verifier, cli, generate_identity
from vouch.crypto import multikey
from vouch.keys import KeyManager
from vouch.verifier import REASON_UNPINNED_DID_KEY


def _did_key_signer() -> Signer:
    """A signer whose DID is a did:key, so its public key resolves offline."""
    kp = generate_identity()
    raw = base64.urlsafe_b64decode(json.loads(kp.public_key_jwk)["x"] + "==")
    return Signer(
        private_key=kp.private_key_jwk, did="did:key:" + multikey.encode_ed25519_public(raw)
    )


def _genuine() -> Dict[str, Any]:
    return _did_key_signer().sign(
        action="read_database",
        target="users_table",
        resource="https://api.example.com/v1/users",
    )


def _tampered() -> Dict[str, Any]:
    """A genuine credential whose intent was edited after it was signed."""
    credential = copy.deepcopy(_genuine())
    credential["credentialSubject"]["intent"]["resource"] = "https://evil.example.com"
    return credential


def _iso(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _forged(resource: str = "https://api.example.com/v1/users", **subject: Any) -> Dict[str, Any]:
    """A well-formed credential that no key ever signed."""
    now = datetime.now(timezone.utc)
    issuer = "did:web:nobody.invalid"
    return {
        "@context": [
            "https://www.w3.org/ns/credentials/v2",
            "https://vouch-protocol.com/contexts/v1",
        ],
        "id": "urn:uuid:00000000-0000-4000-8000-000000000000",
        "type": ["VerifiableCredential", "VouchCredential"],
        "issuer": issuer,
        "validFrom": _iso(now),
        "validUntil": _iso(now + timedelta(minutes=5)),
        "credentialSubject": {
            "id": issuer,
            "vouchVersion": "1.0",
            "intent": {"action": "admin", "target": "everything", "resource": resource},
            **subject,
        },
        "proof": {
            "type": "DataIntegrityProof",
            "cryptosuite": "eddsa-jcs-2022",
            "created": _iso(now),
            "verificationMethod": f"{issuer}#key-1",
            "proofPurpose": "assertionMethod",
            "proofValue": "zThisIsNotASignature",
        },
    }


@pytest.fixture(autouse=True)
def _offline(monkeypatch, tmp_path):
    """No key from the environment, an empty keystore, and no network.

    A verifier that tries to resolve an issuer over the network gets an
    immediate error here, so these tests stay fast and never leave the machine.
    """
    monkeypatch.delenv("VOUCH_PUBLIC_KEY", raising=False)
    monkeypatch.delenv("VOUCH_TRUSTED_DIDS", raising=False)

    orig_init = KeyManager.__init__
    monkeypatch.setattr(
        KeyManager, "__init__", lambda self, key_dir=str(tmp_path): orig_init(self, str(tmp_path))
    )

    def _no_network(*args: Any, **kwargs: Any) -> None:
        raise OSError("network is disabled in this test")

    monkeypatch.setattr(socket, "getaddrinfo", _no_network)
    monkeypatch.setattr(socket.socket, "connect", _no_network)


# ---------------------------------------------------------------------------
# Command line: `vouch verify` with no --key
# ---------------------------------------------------------------------------


def _cli_verify(credential: Dict[str, Any], capsys) -> Any:
    code = cli.main(["verify", json.dumps(credential)])
    return code, capsys.readouterr().out


def test_cli_verify_accepts_a_genuine_did_key_credential_once_its_did_is_trusted(capsys):
    credential = _genuine()
    code, out = _cli_verify(credential, capsys)
    assert code == 1
    assert "INVALID" in out and f"--trust {credential['issuer']}" in out
    code = cli.main(["verify", "--trust", credential["issuer"], json.dumps(credential)])
    out = capsys.readouterr().out
    assert code == 0
    assert "VALID" in out and "INVALID" not in out


def test_cli_verify_without_key_rejects_a_tampered_credential(capsys):
    code, out = _cli_verify(_tampered(), capsys)
    assert code == 1
    assert "INVALID" in out


def test_cli_verify_without_key_rejects_a_credential_nobody_signed(capsys):
    code, out = _cli_verify(_forged(), capsys)
    assert code == 1
    assert "INVALID" in out


def test_cli_verify_json_output_without_key_rejects_a_tampered_credential(capsys):
    code = cli.main(["verify", "--json", json.dumps(_tampered())])
    assert code == 1
    out = json.loads(capsys.readouterr().out)
    assert out["valid"] is False and out["reason"]


# ---------------------------------------------------------------------------
# Library: the static Verifier.verify with no key
# ---------------------------------------------------------------------------


def test_static_verify_without_key_accepts_a_genuine_did_key_credential_once_listed():
    credential = _genuine()
    refused = Verifier.verify(credential)
    assert refused.valid is False and refused.reason == REASON_UNPINNED_DID_KEY
    valid, passport = Verifier.verify(credential, trusted_roots=[credential["issuer"]])
    assert valid is True
    assert passport is not None and passport.intent["action"] == "read_database"


def test_static_verify_without_key_rejects_a_tampered_credential():
    valid, passport = Verifier.verify(_tampered())
    assert valid is False
    assert passport is None


def test_static_verify_without_key_rejects_a_credential_nobody_signed():
    valid, passport = Verifier.verify(_forged())
    assert valid is False
    assert passport is None


def test_static_verify_with_explicit_none_key_rejects_a_tampered_credential():
    valid, _ = Verifier.verify(_tampered(), public_key=None)
    assert valid is False


# ---------------------------------------------------------------------------
# Integrations that pass an optional key through
# ---------------------------------------------------------------------------


def test_an_open_hasura_webhook_rejects_a_credential_nobody_signed():
    from _guard_kit import guard

    from vouch.guard.hasura import HasuraWebhook

    forged = _forged(reputationScore=99)
    resource = forged["credentialSubject"]["intent"]["resource"]
    hook = HasuraWebhook(guard({"allowAnyIssuer": True}, target=None), resource=resource)
    ok, session = hook.authenticate({"Vouch-Credential": json.dumps(forged)})
    assert ok is False
    assert "X-Hasura-Role" not in session


def test_an_open_a2a_card_check_rejects_a_credential_nobody_signed():
    from _guard_kit import guard

    from vouch.guard.a2a import check_agent_card
    from vouch.integrations.a2a import VOUCH_CARD_FIELD

    g = guard({"allowAnyIssuer": True}, target=None)
    assert check_agent_card(g, {"name": "agent", VOUCH_CARD_FIELD: _forged()}).allowed is False


def test_averify_without_key_rejects_a_credential_nobody_signed():
    ok, _ = asyncio.run(Verifier.averify(_forged()))
    assert ok is False


def test_model_verification_without_key_rejects_a_credential_nobody_signed(tmp_path):
    from vouch.integrations import mlflow as model_signing

    path = tmp_path / "model.bin"
    path.write_bytes(b"weights")
    digest = model_signing.compute_model_digest(str(path))
    credential = _forged(resource=f"{model_signing._RESOURCE_PREFIX}{digest}")

    ok, _ = model_signing.verify_model(str(path), credential)
    assert ok is False
