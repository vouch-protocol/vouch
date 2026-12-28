"""
The first-run path: which identity signs, how a locked one opens, what
`vouch onboard` publishes, and what a new user is told.

- One saved identity is used everywhere (CLI, autosign, the sidecar). With
  several and none named, nothing is picked: the refusal lists them and names
  the flag or variable to set.
- VOUCH_KEY_PASSPHRASE and VOUCH_KEY_PASSWORD mean the same thing everywhere.
- `vouch onboard` lists the post-quantum key in did.json exactly when the
  sidecar command it prints signs with both proofs.
- generate_identity() with no domain is a did:key, and verify_agent_call
  reads a did:key issuer's key from the DID, as vouch.verify does.
- `vouch git init` says commits show Verified once the key is on GitHub.
"""

from __future__ import annotations

import argparse
import copy
import json
import logging
import os
import re
import types

import pytest

import vouch
import vouch.autosign as autosign
from vouch import cli
from vouch.tools import onboard
from vouch.servers import common as server_common
import _go_sidecar  # noqa: E402
from vouch.did.web import DIDDocument
from vouch.keys import KeyManager, generate_identity, passphrase_from_env
from vouch.signer import Signer
from _agent_call import agent_call as verify_agent_call  # noqa: E402

INTENT = {"action": "read", "target": "calendar", "resource": "calendar/alice"}
WEB = "did:web:agent.example.org"
PASSPHRASE = "correct horse"


@pytest.fixture
def keystore(tmp_path, monkeypatch):
    """Every KeyManager() uses a temp folder; no identity setting leaks in."""
    folder = tmp_path / "keys"
    folder.mkdir()
    orig_init = KeyManager.__init__
    monkeypatch.setattr(
        KeyManager, "__init__", lambda self, key_dir=str(folder): orig_init(self, str(folder))
    )
    for name in (
        "VOUCH_PRIVATE_KEY",
        "VOUCH_DID",
        "VOUCH_KEY_PASSPHRASE",
        "VOUCH_KEY_PASSWORD",
        "VOUCH_KEYSTORE",
        "VOUCH_AUTO_IDENTITY",
        "VOUCH_TRUSTED_ROOTS",
        server_common.SEED_ENV,
        "VOUCH_SIDECAR_TOKEN",
    ):
        monkeypatch.delenv(name, raising=False)
    autosign.reset_default_signer()
    yield folder
    autosign.reset_default_signer()


def _save(domain=None, password=None):
    keys = generate_identity(domain)
    KeyManager().save_identity(keys, password=password)
    return keys


def _verifies(credential, did):
    ok, passport = vouch.verify(
        credential, trusted_root=[did], replay_store=False, allow_did_resolution=False
    )
    return ok and passport.issuer == did


# ---------------------------------------------------------------------------
# VOUCH_KEY_PASSPHRASE (VOUCH_KEY_PASSWORD was removed in release 4.0)
# ---------------------------------------------------------------------------


def test_only_the_passphrase_variable_is_read():
    assert passphrase_from_env({}) is None
    assert passphrase_from_env({"VOUCH_KEY_PASSWORD": "b"}) is None
    assert passphrase_from_env({"VOUCH_KEY_PASSPHRASE": "a"}) == "a"
    assert passphrase_from_env({"VOUCH_KEY_PASSPHRASE": "", "VOUCH_KEY_PASSWORD": "b"}) is None


class _NoKeyring:
    def __init__(self, *a, **k):
        raise RuntimeError("no OS keyring here")


@pytest.mark.parametrize("name", ["VOUCH_KEY_PASSPHRASE"])
def test_agent_saves_a_locked_file_with_the_passphrase(keystore, monkeypatch, name):
    from vouch.keys import store as ks

    monkeypatch.setattr(ks, "KeyringKeyStore", _NoKeyring)
    monkeypatch.setenv(name, PASSPHRASE)
    agent = vouch.AgentIdentity()
    km = KeyManager()
    assert km.is_locked(agent.did)
    assert km.load_identity(agent.did, PASSPHRASE).did == agent.did


@pytest.mark.parametrize("name", ["VOUCH_KEY_PASSPHRASE"])
def test_a_server_opens_a_locked_identity_with_the_passphrase(keystore, name):
    keys = _save(password=PASSPHRASE)
    identity = server_common.resolve_identity(environ={name: PASSPHRASE})
    assert identity.did == keys.did and identity.source == server_common.KEY_FROM_KEYSTORE


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_a_server_says_that_others_can_open_the_saved_identity(keystore):
    keys = _save()
    os.chmod(KeyManager()._get_filename(keys.did), 0o660)
    for environ in ({}, {server_common.DID_ENV: keys.did}):
        with pytest.raises(server_common.SetupError, match="chmod 600") as refused:
            server_common.resolve_identity(environ=environ)
        assert "vouch init" not in str(refused.value)


def test_a_server_takes_the_saved_identity_vouch_did_names(keystore):
    first, second = _save(), _save(WEB[len("did:web:") :])
    with pytest.raises(server_common.SetupError, match="several identities found"):
        server_common.resolve_identity(environ={})
    for chosen in (first, second):
        identity = server_common.resolve_identity(environ={server_common.DID_ENV: chosen.did})
        assert identity.did == chosen.did
    with pytest.raises(
        server_common.SetupError, match="no signing key for did:web:gone.example.org"
    ):
        server_common.resolve_identity(environ={server_common.DID_ENV: "did:web:gone.example.org"})


# ---------------------------------------------------------------------------
# autosign (vouch.sign_tools): one identity, never a silent pick
# ---------------------------------------------------------------------------


def test_protect_signs_as_the_only_saved_identity(keystore):
    keys = _save()
    autosign.sign_intent("read", target="calendar", resource="calendar/alice")
    assert _verifies(autosign.current_credential(), keys.did)
    assert autosign.identity_problem() is None


def test_protect_refuses_to_pick_between_several_identities(keystore, caplog):
    first, second = _save(), _save(WEB[len("did:web:") :])
    ran = []
    tool = vouch.sign_tools([lambda: ran.append(1)])[0]
    with caplog.at_level(logging.ERROR, logger="vouch.autosign"):
        with pytest.raises(autosign.SigningRefusedError, match="set VOUCH_DID"):
            tool()
    # The tool does not run, and nothing is signed as an identity nobody chose.
    assert ran == [] and autosign.current_credential() is None
    problem = autosign.identity_problem()
    expected = (
        f"several identities are saved ({', '.join(sorted([first.did, second.did]))}): set "
        "VOUCH_DID to the one to sign as"
    )
    assert problem == expected
    assert expected in caplog.text
    assert "Calls that must be signed are refused until then" in caplog.text


def test_protect_signs_as_the_identity_vouch_did_names(keystore, monkeypatch):
    _save()
    chosen = _save(WEB[len("did:web:") :])
    monkeypatch.setenv("VOUCH_DID", WEB)
    credential = autosign.sign_intent("read", target="calendar", resource="calendar/alice")
    assert credential["issuer"] == WEB
    ok, _ = vouch.verify(credential, public_key=chosen.public_key_jwk, replay_store=False)
    assert ok

    autosign.reset_default_signer()
    monkeypatch.setenv("VOUCH_DID", "did:web:gone.example.org")
    assert autosign.sign_intent("read") is None
    assert autosign.identity_problem().startswith(
        "VOUCH_DID is did:web:gone.example.org, but no identity is saved for it"
    )


@pytest.mark.parametrize("name", ["VOUCH_KEY_PASSPHRASE"])
def test_protect_opens_a_locked_identity_from_the_environment(keystore, monkeypatch, name):
    keys = _save(password=PASSPHRASE)
    assert autosign.sign_intent("read") is None
    assert autosign.identity_problem() == (
        f"the identity {keys.did} is locked with a passphrase: set VOUCH_KEY_PASSPHRASE to it"
    )

    autosign.reset_default_signer()
    monkeypatch.setenv(name, PASSPHRASE)
    credential = autosign.sign_intent("read", target="calendar", resource="calendar/alice")
    assert _verifies(credential, keys.did)

    autosign.reset_default_signer()
    monkeypatch.setenv(name, "wrong")
    assert autosign.sign_intent("read") is None
    assert (
        autosign.identity_problem() == f"VOUCH_KEY_PASSPHRASE is not the passphrase of {keys.did}"
    )


# ---------------------------------------------------------------------------
# The CLI: no prompt, no traceback
# ---------------------------------------------------------------------------


def test_root_commands_refuse_to_pick_between_several_identities(keystore, capsys, monkeypatch):
    _save(), _save(WEB[len("did:web:") :])
    monkeypatch.setattr("builtins.input", lambda *a: pytest.fail("prompted for a choice"))
    assert cli._load_stored_signer(None) is None
    err = capsys.readouterr().err
    assert "several identities are saved; choose one with --did or VOUCH_DID:" in err
    assert cli._load_stored_signer(WEB).did == WEB


def test_init_cancelled_at_the_passphrase_prompt_saves_nothing(keystore, capsys, monkeypatch):
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: True)

    def ctrl_d(prompt=""):
        raise EOFError

    monkeypatch.setattr(cli.getpass, "getpass", ctrl_d)
    args = types.SimpleNamespace(domain=None, env=False, yes=False, did=None)
    assert cli.cmd_init(args) == 1
    assert "Cancelled: no identity was saved." in capsys.readouterr().err
    assert list(keystore.glob("*.json")) == []


def test_sign_with_a_locked_identity_and_no_terminal_says_what_to_set(keystore, capsys):
    keys = _save(password=PASSPHRASE)
    args = types.SimpleNamespace(
        message=json.dumps(INTENT), json=True, key=None, did=None, valid_for=None, header=False
    )
    assert cli.cmd_sign(args) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == (
        f"Error: the identity {keys.did} is locked with a passphrase. Set VOUCH_KEY_PASSPHRASE "
        "to it, or run this in a terminal to be asked for it.\n"
    )


# ---------------------------------------------------------------------------
# vouch onboard: did.json and the sidecar command agree
# ---------------------------------------------------------------------------


def _onboard(tmp_path, monkeypatch, capsys, post_quantum):
    monkeypatch.setattr(onboard, "STATE_PATH", tmp_path / "state.json")
    out = tmp_path / "out"
    out.mkdir(exist_ok=True)
    args = types.SimpleNamespace(
        quick=True,
        domain="agent.example.org",
        non_interactive=True,
        out_dir=str(out),
        post_quantum=post_quantum,
    )
    assert onboard.cmd_onboard(args) == 0
    printed = capsys.readouterr().out
    command = re.search(r"vouch sidecar (--did \S+) --policy", printed)
    assert command, printed
    document = json.loads((out / "did.json").read_text())
    policy = json.loads((out / "vouch-policy.json").read_text())
    return command.group(1).split(), document, policy


def _sign_with_sidecar(flags, keystore, tmp_path, hybrid):
    """Sign INTENT with the Go sidecar started with ``flags`` on this keystore,
    signing with both proofs when ``hybrid`` (signing.hybrid)."""
    home = _go_sidecar.home_with_keystore(str(tmp_path / "home"), str(keystore))
    with _go_sidecar.running(flags, home, policy={"signing": {"hybrid": hybrid}}) as url:
        status, credential = _go_sidecar.post(url, "/sign", {"intent": INTENT})
    assert status == 200, credential
    return credential


def _serve(monkeypatch, document):
    parsed = DIDDocument.from_json(document)
    monkeypatch.setattr("vouch.did.web._fetch_document", lambda did, timeout, verify_ssl: parsed)


@pytest.mark.parametrize("post_quantum", [False, True])
def test_onboard_did_json_verifies_what_its_sidecar_command_signs(
    keystore, tmp_path, monkeypatch, capsys, post_quantum
):
    if post_quantum:
        pytest.importorskip("pqcrypto.sign.ml_dsa_44")
    flags, document, policy = _onboard(tmp_path, monkeypatch, capsys, post_quantum)
    ids = [vm["id"] for vm in document["verificationMethod"]]
    hybrid = policy.get("signing", {}).get("hybrid", False)
    assert hybrid == post_quantum
    assert ids == ([f"{WEB}#key-1", f"{WEB}#key-2"] if post_quantum else [f"{WEB}#key-1"])

    credential = _sign_with_sidecar(flags, keystore, tmp_path, hybrid)
    assert isinstance(credential["proof"], list) == post_quantum
    _serve(monkeypatch, document)
    ok, passport = vouch.verify(credential, replay_store=False)
    assert ok and passport.issuer == WEB


def test_a_did_json_with_key_2_refuses_a_classical_sidecar(keystore, tmp_path, monkeypatch, capsys):
    """Why the two must agree: a published #key-2 makes verifiers require the
    post-quantum proof, which a sidecar without signing.hybrid does not make."""
    pytest.importorskip("pqcrypto.sign.ml_dsa_44")
    flags, document, _policy = _onboard(tmp_path, monkeypatch, capsys, post_quantum=True)
    classical = _sign_with_sidecar(flags, keystore, tmp_path, hybrid=False)
    _serve(monkeypatch, document)
    outcome = vouch.verify(classical, replay_store=False)
    assert not outcome[0] and outcome.reason == "a post-quantum proof is required"


# ---------------------------------------------------------------------------
# generate_identity, verify_agent_call and vouch git init
# ---------------------------------------------------------------------------


def test_generate_identity_without_a_domain_signs_as_a_did_key():
    keys = generate_identity()
    assert keys.did.startswith("did:key:z6Mk")
    credential = Signer.from_keypair(keys).sign(intent=INTENT)
    assert _verifies(credential, keys.did)
    assert generate_identity("agent.example.org").did == WEB


def test_verify_agent_call_reads_a_did_key_issuer_from_the_did():
    keys = generate_identity()
    credential = Signer.from_keypair(keys).sign(intent=INTENT)
    verdict = verify_agent_call(credential, replay_store=False)
    assert verdict.ok and verdict.identity_ok and verdict.reasons == []
    assert verdict.passport.issuer == keys.did

    altered = copy.deepcopy(credential)
    altered["credentialSubject"]["intent"]["action"] = "delete"
    assert verify_agent_call(altered, replay_store=False).reasons == ["credential_invalid"]

    # The issuer named is someone else's did:key: its key does not verify.
    relabelled = copy.deepcopy(credential)
    relabelled["issuer"] = generate_identity().did
    assert not verify_agent_call(relabelled, replay_store=False).ok

    # A did:web issuer still needs its key given.
    web = Signer.from_keypair(generate_identity("agent.example.org")).sign(intent=INTENT)
    assert verify_agent_call(web, replay_store=False).reasons == ["no_public_key"]


@pytest.mark.skipif(os.name != "posix", reason="a program made of a shell script")
def test_another_program_called_gh_uploads_nothing(tmp_path, monkeypatch, capsys):
    ran = tmp_path / "ran"
    gh = tmp_path / "gh"
    gh.write_text(f'#!/bin/sh\necho "$@" >> {ran}\necho gh 3.0.0\n')
    gh.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setattr(cli.webbrowser, "open", lambda url: None)
    monkeypatch.setattr("builtins.input", lambda *a: "")
    assert cli._upload_ssh_key("ssh-ed25519 AAAA") is False
    assert ran.read_text() == "--version\n"
    gh.write_text(f'#!/bin/sh\necho "$@" >> {ran}\necho "gh version 2.60.0 (2025-01-01)"\n')
    assert cli._upload_ssh_key("ssh-ed25519 AAAA") is True


@pytest.mark.parametrize("uploaded", [True, False])
def test_git_init_says_verified_once_the_key_is_on_github(monkeypatch, capsys, uploaded):
    monkeypatch.setattr(cli, "_export_vouch_key_to_ssh", lambda: ("ssh-ed25519 AAAA", "did:key:z"))
    monkeypatch.setattr(cli, "_configure_git_signing", lambda path, did: None)
    monkeypatch.setattr(cli, "_upload_ssh_key", lambda public: uploaded)
    assert cli.cmd_git_init(types.SimpleNamespace(no_trailer=True, no_badge=True)) == 0
    out = capsys.readouterr().out
    assert "will show ✅ Verified" not in out
    if uploaded:
        assert (
            "All future commits will be signed. GitHub shows them as Verified: the signing key "
            "is on your GitHub account." in out
        )
    else:
        assert (
            "All future commits will be signed. GitHub shows them as Verified once the signing "
            "key above is uploaded to your GitHub account as a Signing Key." in out
        )
