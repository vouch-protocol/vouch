"""VOUCH_KEY: the one environment variable that says where the signing key is."""

from __future__ import annotations

import os

import importlib.util
import json

import pytest

from vouch.keys import keyfile
from vouch.keys.source import (
    KeySourceError,
    did_key_for,
    key_spec,
    load_private_key,
    parse_key_spec,
    private_jwk_to_multikey,
    private_multikey_to_jwk,
)
from vouch.keys import generate_identity


def test_each_form_is_read():
    assert parse_key_spec("ephemeral").kind == "ephemeral"
    assert parse_key_spec("ephemeral:dev.example").value == "dev.example"
    assert parse_key_spec("keyring:did:web:a.example").value == "did:web:a.example"
    assert parse_key_spec("kms:aws:arn:aws:kms:eu:1:key/x").value == "aws:arn:aws:kms:eu:1:key/x"
    assert parse_key_spec("/etc/vouch/agent.key").kind == "file"
    keys = generate_identity()
    assert parse_key_spec(keys.private_key_jwk).kind == "inline"
    inline = parse_key_spec(private_jwk_to_multikey(keys.private_key_jwk))
    assert inline.kind == "inline" and json.loads(inline.value)["d"] == json.loads(
        keys.private_key_jwk
    )["d"].rstrip("=")


@pytest.mark.parametrize(
    "value", ["", "ephemeral:", "keyring:nope", "kms:azure:x", "kms:aws:", '{"kty": "OKP"}', "{bad"]
)
def test_bad_values_are_refused(value):
    with pytest.raises(KeySourceError):
        parse_key_spec(value)


@pytest.mark.parametrize(
    "name",
    [
        "VOUCH_PRIVATE_KEY",
        "VOUCH_ED25519_SEED",
        "VOUCH_KEYSTORE",
        "VOUCH_SIDECAR_KMS",
        "VOUCH_AUTO_IDENTITY",
        "VOUCH_KEY_PASSWORD",
    ],
)
def test_a_removed_setting_is_named_with_its_replacement(name):
    with pytest.raises(KeySourceError, match=f"{name} was removed in release 4.0: use "):
        key_spec({name: "x"})


def test_unset_means_none():
    assert key_spec({}) is None
    assert key_spec({"VOUCH_KEY": "  "}) is None


def test_a_key_file_in_the_multikey_format_is_read(tmp_path):
    keys = generate_identity()
    path = tmp_path / "agent.key"
    path.write_text(keyfile.dumps(keyfile.from_key_pair(keys)))
    os.chmod(path, 0o600)
    jwk, did = load_private_key(parse_key_spec(str(path)))
    assert did == keys.did
    assert json.loads(jwk)["x"] == json.loads(keys.public_key_jwk)["x"].rstrip("=")
    inline_jwk, inline_did = load_private_key(parse_key_spec(path.read_text()))
    assert inline_did == keys.did and inline_jwk == jwk


def test_a_private_multikey_file_and_a_bad_file(tmp_path):
    keys = generate_identity()
    path = tmp_path / "agent.mk"
    path.write_text(private_jwk_to_multikey(keys.private_key_jwk) + "\n")
    os.chmod(path, 0o600)
    jwk, did = load_private_key(parse_key_spec(str(path)))
    assert did is None and did_key_for(jwk).startswith("did:key:z6Mk")
    bad = tmp_path / "bad.key"
    bad.write_text('{"id": "did:web:a.example"}')
    os.chmod(bad, 0o600)
    with pytest.raises(KeySourceError, match="is not a key file"):
        load_private_key(parse_key_spec(str(bad)))
    with pytest.raises(KeySourceError, match="cannot read"):
        load_private_key(parse_key_spec(str(tmp_path / "missing.key")))


def test_keyring_means_the_os_keyring(monkeypatch):
    import vouch.keys.store as ks

    keys = generate_identity()
    stored = {}

    class FakeKeyring:
        def __init__(self, service=None):
            self.service = service or "vouch-protocol"

        def load(self, did):
            stored["asked"] = (self.service, did)
            return keys

    monkeypatch.setattr(ks, "KeyringKeyStore", FakeKeyring)
    jwk, did = load_private_key(parse_key_spec(f"keyring:{keys.did}"))
    assert stored["asked"] == ("vouch-protocol", keys.did) and did == keys.did


def test_a_private_multikey_round_trips():
    keys = generate_identity()
    mk = private_jwk_to_multikey(keys.private_key_jwk)
    assert json.loads(private_multikey_to_jwk(mk))["d"] == json.loads(keys.private_key_jwk)[
        "d"
    ].rstrip("=")
    with pytest.raises(KeySourceError):
        private_multikey_to_jwk("z6MkfNgp2mX1VXAdG8p2bfSamJrFyBFb4CTxzp2bHEdpctXz")


def test_autosign_signs_with_the_key_vouch_key_names(monkeypatch, tmp_path):
    from vouch.autosign import identity_problem, reset_default_signer, resolve_signer

    keys = generate_identity()
    path = tmp_path / "agent.key"
    path.write_text(keyfile.dumps(keyfile.from_key_pair(keys)))
    os.chmod(path, 0o600)
    monkeypatch.setenv("VOUCH_KEY", str(path))
    monkeypatch.delenv("VOUCH_DID", raising=False)
    reset_default_signer()
    try:
        assert resolve_signer().did == keys.did
        monkeypatch.setenv("VOUCH_PRIVATE_KEY", keys.private_key_jwk)
        reset_default_signer()
        assert resolve_signer() is None
        assert "VOUCH_PRIVATE_KEY was removed in release 4.0" in identity_problem()
    finally:
        reset_default_signer()


# A mistyped VOUCH_KEY is often the key itself. No message, log record or tool
# answer may repeat it.
RAW_SECRETS = [
    "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A",
    "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIJ+DYvh6SEqVTm50DFtMDoQikTmiCqirVv9mWG9qfSnF\n"
    "-----END PRIVATE KEY-----",
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
    "MC4CAQAwBQYDK2VwBCIEIJ+DYvh6SEqVTm50DFtMDoQikTmiCqirVv9mWG9qfSnF",
    "line one\nline two",
]


def _leaks(text, secret):
    lines = [part for part in secret.splitlines() if len(part) >= 8]
    return secret in text or any(part in text for part in lines)


@pytest.mark.parametrize("secret", RAW_SECRETS)
def test_raw_key_material_is_refused_without_repeating_it(secret):
    with pytest.raises(KeySourceError) as caught:
        parse_key_spec(secret)
    message = str(caught.value)
    assert not _leaks(message, secret)
    assert "keyring:<did>" in message and "key file path" in message


def test_a_raw_looking_value_that_is_a_real_file_is_still_a_path(tmp_path, monkeypatch):
    name = "a" * 64
    (tmp_path / name).write_text(private_jwk_to_multikey(generate_identity().private_key_jwk))
    os.chmod((tmp_path / name), 0o600)
    monkeypatch.chdir(tmp_path)
    assert parse_key_spec(name).kind == "file"


def test_read_errors_never_name_the_path_or_the_text(tmp_path):
    missing = str(tmp_path / "secret-name.key")
    with pytest.raises(KeySourceError) as caught:
        load_private_key(parse_key_spec(missing))
    assert str(caught.value) == "VOUCH_KEY: cannot read the key file (FileNotFoundError)"
    bad = tmp_path / "bad.key"
    bad.write_text('{"id": "did:web:secret.example", "verificationMethod": "x"}')
    os.chmod(bad, 0o600)
    with pytest.raises(KeySourceError) as caught:
        load_private_key(parse_key_spec(str(bad)))
    assert str(bad) not in str(caught.value) and "secret.example" not in str(caught.value)


@pytest.mark.skipif(
    importlib.util.find_spec("mcp") is None, reason="the MCP signer needs the MCP SDK"
)
@pytest.mark.parametrize("secret", RAW_SECRETS)
def test_autosign_logs_and_answers_never_repeat_the_value(secret, monkeypatch, tmp_path, caplog):
    import logging

    from vouch import autosign
    from vouch.servers import mcp_signer

    monkeypatch.setenv("VOUCH_DIR", str(tmp_path))
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("VOUCH_KEY", secret)
    monkeypatch.delenv("VOUCH_DID", raising=False)
    autosign.reset_default_signer()
    try:
        with caplog.at_level(logging.DEBUG):
            assert autosign.resolve_signer() is None
            problem = autosign.identity_problem() or ""
            answer = mcp_signer._no_identity_message()
            principal = generate_identity(domain="principal.example.com")
            from vouch.signer import Signer

            grant = autosign.delegate(
                action="charge",
                target="api.bank",
                resource="invoices",
                to="did:web:agent.example",
                signer=Signer(private_key=principal.private_key_jwk, did=principal.did),
            )

            @autosign.signed(
                action="charge", target="api.bank", resource="invoices/1", parent_credential=grant
            )
            def charge():
                return "ran"

            with pytest.raises(autosign.SigningRefusedError) as refused:
                charge()
        assert "raw key material" in problem
        for text in [problem, answer, str(refused.value), caplog.text]:
            assert not _leaks(text, secret)
        for record in caplog.records:
            assert not _leaks(record.getMessage(), secret)
    finally:
        autosign.reset_default_signer()
