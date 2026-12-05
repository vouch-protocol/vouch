"""`vouch verify --json` says why a credential was refused.

A script or CI job reads the JSON, so a refusal carries the same reason the
plain output prints: a tampered credential, an expired one and an unnamed
signer each give a different reason. The exit code stays 1, and the success
JSON is unchanged.
"""

import copy
import functools
import json
from datetime import datetime, timedelta, timezone

from tests.test_verify_without_key import _did_key_signer
from vouch import cli
from vouch.verifier import REASON_UNPINNED_DID_KEY


def _no_network(*args, **kwargs):
    raise OSError("network disabled for this test")


def _verify_json(args, capsys):
    code = cli.main(["verify", "--json", *args])
    return code, json.loads(capsys.readouterr().out)


def _signed(valid_seconds=None):
    signer = _did_key_signer()
    kwargs = {"valid_seconds": valid_seconds} if valid_seconds else {}
    return signer.sign(action="pay", target="billing-api", resource="invoices/42", **kwargs)


def test_an_unnamed_did_key_signer_is_refused_with_its_reason(capsys):
    credential = _signed()
    code, out = _verify_json([json.dumps(credential)], capsys)
    assert code == 1
    assert out["valid"] is False
    assert out["reason"] == REASON_UNPINNED_DID_KEY
    assert out["iss"] == credential["issuer"]


def test_a_tampered_credential_gives_a_different_reason(capsys):
    credential = _signed()
    tampered = copy.deepcopy(credential)
    tampered["credentialSubject"]["intent"]["target"] = "someone-else"
    code, out = _verify_json(["--trust", credential["issuer"], json.dumps(tampered)], capsys)
    assert code == 1
    assert out["valid"] is False
    assert out["reason"] and out["reason"] != REASON_UNPINNED_DID_KEY


def test_an_expired_credential_gives_its_own_reason(capsys, monkeypatch):
    credential = _signed(valid_seconds=60)
    later = datetime.now(timezone.utc) + timedelta(hours=1)
    monkeypatch.setattr(
        cli, "resolve_and_verify", functools.partial(cli.resolve_and_verify, now=later)
    )
    code, out = _verify_json(["--trust", credential["issuer"], json.dumps(credential)], capsys)
    assert code == 1
    assert out["valid"] is False
    assert out["reason"] not in (None, REASON_UNPINNED_DID_KEY)
    assert "expir" in out["reason"].lower() or "valid" in out["reason"].lower()


def test_a_credential_with_no_resolvable_key_gives_a_reason(capsys, monkeypatch):
    import socket

    monkeypatch.setattr(socket, "getaddrinfo", _no_network)
    monkeypatch.setattr(socket.socket, "connect", _no_network)
    credential = _signed()
    credential = copy.deepcopy(credential)
    credential["issuer"] = "did:web:nobody.example"
    credential["proof"]["verificationMethod"] = "did:web:nobody.example#key-1"
    code, out = _verify_json([json.dumps(credential)], capsys)
    assert code == 1
    assert out["valid"] is False and out["reason"]


def test_success_json_is_unchanged(capsys):
    credential = _signed()
    code, out = _verify_json(["--trust", credential["issuer"], json.dumps(credential)], capsys)
    assert code == 0
    assert out["valid"] is True and "reason" not in out
    assert out["iss"] == credential["issuer"]


def test_paths_under_home_print_with_a_tilde(monkeypatch, tmp_path):
    import os

    monkeypatch.setenv("HOME", str(tmp_path))
    inside = os.path.join(str(tmp_path), ".vouch", "keyfiles", "agent.json")
    assert cli._home_short(inside) == os.path.join("~", ".vouch", "keyfiles", "agent.json")
    assert cli._home_short("/elsewhere/agent.json") == "/elsewhere/agent.json"
    assert cli._home_short(str(tmp_path) + "x/agent.json") == str(tmp_path) + "x/agent.json"
