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
    assert out["issuer"] == credential["issuer"]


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
    assert out["issuer"] == credential["issuer"]


def test_paths_under_home_print_with_a_tilde(monkeypatch, tmp_path):
    import os

    monkeypatch.setenv("HOME", str(tmp_path))
    inside = os.path.join(str(tmp_path), ".vouch", "keyfiles", "agent.json")
    assert cli._home_short(inside) == os.path.join("~", ".vouch", "keyfiles", "agent.json")
    assert cli._home_short("/elsewhere/agent.json") == "/elsewhere/agent.json"
    assert cli._home_short(str(tmp_path) + "x/agent.json") == str(tmp_path) + "x/agent.json"


def test_a_second_unnamed_signer_gets_a_sentence_and_a_next_step(capsys, tmp_path, monkeypatch):
    monkeypatch.setenv("VOUCH_DIR", str(tmp_path / "verifier"))
    trusted = _signed()
    assert cli.main(["trust", trusted["issuer"]]) == 0
    capsys.readouterr()
    impostor = _signed()

    code = cli.main(["verify", json.dumps(impostor)])
    out = capsys.readouterr().out
    assert code == 1
    assert "delegation_chain_required" not in out
    assert "not one of the names you trust" in out
    assert f"vouch trust {impostor['issuer']}" in out

    code, refused = _verify_json([json.dumps(impostor)], capsys)
    assert code == 1
    assert refused["reason"] == cli._NOT_TRUSTED_NO_GRANT


def test_a_missing_file_is_named(capsys, tmp_path):
    missing = str(tmp_path / "forged.json")
    assert cli.main(["verify", missing]) == 1
    err = capsys.readouterr().err
    assert f"file not found: {missing}" in err
    assert "not valid JSON" not in err


def test_an_empty_file_is_reported_as_empty(capsys, tmp_path):
    empty = tmp_path / "empty.json"
    empty.write_text("")
    assert cli.main(["verify", str(empty)]) == 1
    assert f"the file is empty: {empty}" in capsys.readouterr().err


def test_a_file_with_bad_json_still_says_so(capsys, tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("not json")
    assert cli.main(["verify", str(bad)]) == 1
    assert "not valid JSON" in capsys.readouterr().err


def test_a_grant_is_recognised_and_called_a_grant(capsys, tmp_path):
    root = _did_key_signer()
    agent = _did_key_signer()
    grant = root.sign({"action": "read", "resource": "invoices", "delegatee": agent.did})
    path = tmp_path / "grant.json"
    path.write_text(json.dumps(grant))
    code, out = _verify_json(["--trust", root.did, str(path)], capsys)
    assert code == 0
    assert out["valid"] is True
    assert out["grant_to"] == agent.did
    # A credential to act on still needs its target, and is not called a grant.
    call = root.sign({"action": "read", "target": "t", "resource": "invoices"})
    code, out = _verify_json(["--trust", root.did, json.dumps(call)], capsys)
    assert code == 0 and "grant_to" not in out


def test_a_credential_that_names_a_member_twice_is_refused(capsys):
    credential = _signed()
    text = json.dumps(credential, separators=(",", ":"))
    assert cli.main(["verify", "--trust", credential["issuer"], text]) == 0
    capsys.readouterr()
    doubled = text.replace('"action":"pay"', '"action":"delete","action":"pay"', 1)
    assert doubled != text
    assert cli.main(["verify", "--trust", credential["issuer"], doubled]) == 1
    assert "repeats a member name" in capsys.readouterr().err
