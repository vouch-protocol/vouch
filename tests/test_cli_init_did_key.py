"""
`vouch init` without --domain makes a did:key identity.

A did:key carries its own public key, so what it signs verifies offline with
nothing hosted. These tests cover the new default, the keystore file naming and
lookup for a did:key, `vouch whoami`, `vouch did-document`, and the commands
that build on the saved identity: `vouch sign`, `vouch delegate`,
`vouch verify`, the sidecar and `vouch init --add-post-quantum-key`.
"""

from __future__ import annotations

import base64
import json
import logging
import os
import re
import types

import pytest

import vouch
from vouch import cli
import _go_sidecar  # noqa: E402
from vouch.agent import _did_key_from_pub_jwk
from vouch.did.web import DIDDocument
from vouch.keys import MLDSA44, KeyManager, generate_identity
from vouch.signer import Signer
from vouch.verifier import verify as resolve_and_verify

DID_KEY = re.compile(r"^did:key:z6Mk[1-9A-HJ-NP-Za-km-z]+$")


@pytest.fixture
def temp_keystore(tmp_path, monkeypatch):
    """Point KeyManager at a temp directory and clear identity settings."""
    keystore = tmp_path / "keys"
    keystore.mkdir()
    orig_init = KeyManager.__init__
    monkeypatch.setattr(
        KeyManager, "__init__", lambda self, key_dir=str(keystore): orig_init(self, str(keystore))
    )
    for name in (
        "VOUCH_PRIVATE_KEY",
        "VOUCH_DID",
        "VOUCH_KEY_PASSPHRASE",
        "VOUCH_KEY_PASSWORD",
        "VOUCH_KEYSTORE",
        "VOUCH_TRUSTED_ROOTS",
        "VOUCH_ED25519_SEED",
    ):
        monkeypatch.delenv(name, raising=False)
    return keystore


def _init(domain=None, **extra):
    args = {"domain": domain, "env": False, "yes": True, "did": None}
    args.update(extra)
    return cli.cmd_init(types.SimpleNamespace(**args))


def _only_identity(keystore):
    files = sorted(keystore.glob("*.json"))
    assert len(files) == 1, files
    return json.loads(files[0].read_text()), files[0]


# ---------------------------------------------------------------------------
# The new default
# ---------------------------------------------------------------------------


@pytest.mark.post_quantum_default
def test_init_without_domain_saves_a_did_key(temp_keystore, capsys):
    assert _init() == 0
    captured = capsys.readouterr()
    data, path = _only_identity(temp_keystore)
    did = data["id"]

    assert DID_KEY.match(did)
    # The DID is made from the key the same way vouch.AgentIdentity() makes it.
    assert did == _did_key_from_pub_jwk(data["public_key"])
    assert f"DID: {did}" in captured.out
    assert "needs nothing hosted" in captured.out
    assert "example.com" not in captured.out + captured.err
    assert "did:web" not in captured.out
    # It also gets the post-quantum key, as a did:web identity does.
    assert KeyManager().load_identity(did).key_for(MLDSA44) is not None


# With both keys from the start, a second run changes nothing in the file.
@pytest.mark.post_quantum_default
def test_running_init_again_keeps_the_did_key(temp_keystore, capsys):
    assert _init() == 0
    first, _ = _only_identity(temp_keystore)
    capsys.readouterr()

    assert _init() == 0
    out = capsys.readouterr().out
    again, _ = _only_identity(temp_keystore)
    assert again["id"] == first["id"]
    assert again.get("cipher") == first.get("cipher")
    assert again.get("private_key") == first.get("private_key")
    assert f"An identity for {first['id']} already exists. Its key is kept." in out


def test_several_did_keys_saved_makes_no_new_one(temp_keystore, capsys):
    km = KeyManager()
    for _ in range(2):
        km.save_identity(cli._new_did_key_identity(post_quantum=False))
    before = sorted(p.name for p in temp_keystore.glob("*.json"))

    assert _init() == 0
    out = capsys.readouterr().out
    assert sorted(p.name for p in temp_keystore.glob("*.json")) == before
    assert "no new one was made" in out and "--did" in out


def test_a_did_web_identity_does_not_stop_a_did_key_being_made(temp_keystore):
    assert _init("agent.example.org") == 0
    assert _init() == 0
    dids = sorted(entry["did"] for entry in KeyManager().list_identities())
    assert len(dids) == 2
    assert dids[0].startswith("did:key:") and dids[1] == "did:web:agent.example.org"


def test_init_with_domain_still_makes_did_web(temp_keystore, capsys):
    assert _init("example.org") == 0
    out = capsys.readouterr().out
    data, path = _only_identity(temp_keystore)
    assert data["id"] == "did:web:example.org"
    assert path.name == "did-web-example.org.json"
    # It says where the DID document goes and how to make it.
    assert "Before anyone can verify what did:web:example.org signs" in out
    assert "https://example.org/.well-known/did.json" in out
    assert "vouch did-document" in out


def test_init_with_a_path_domain_names_the_path_url(temp_keystore, capsys):
    assert _init("example.org:agents:alice") == 0
    out = capsys.readouterr().out
    assert "https://example.org/agents/alice/did.json" in out


def _exports(out):
    did = re.search(r"export VOUCH_DID='([^']+)'", out).group(1)
    private = re.search(r"export VOUCH_KEY='([^']+)'", out).group(1)
    return did, private


def test_init_env_without_domain_creates_saves_and_prints_a_did_key(temp_keystore, capsys):
    assert _init(env=True) == 0
    captured = capsys.readouterr()
    did, private = _exports(captured.out)
    assert DID_KEY.match(did)
    public = json.dumps({k: v for k, v in json.loads(private).items() if k != "d"})
    assert did == _did_key_from_pub_jwk(public)
    assert "needs nothing hosted" in captured.err
    # Only the two export lines go to stdout, so `eval "$(vouch init --env)"` works.
    assert captured.out.splitlines() == [
        f"export VOUCH_DID='{did}'",
        f"export VOUCH_KEY='{private}'",
    ]
    # The identity is saved, and the printed key is the saved key.
    data, path = _only_identity(temp_keystore)
    assert data["id"] == did
    assert f"# New identity {did}, saved to {path}, its lock kept in the Secret Service" in (
        captured.err
    )
    assert KeyManager().load_identity(did).private_key_jwk == private


def test_init_env_prints_the_saved_identity_and_never_a_second_key(temp_keystore, capsys):
    assert _init() == 0
    saved, path = _only_identity(temp_keystore)
    capsys.readouterr()
    for _ in range(2):
        assert _init(env=True) == 0
        captured = capsys.readouterr()
        did, private = _exports(captured.out)
        assert did == saved["id"]
        assert private == KeyManager().load_identity(did).private_key_jwk
        assert f"# Your saved identity {did}, from {path}" in captured.err
    assert _only_identity(temp_keystore)[0] == saved


def test_init_env_signs_with_the_key_verify_uses(temp_keystore, capsys, monkeypatch):
    """The keys --env prints sign credentials the keystore's key verifies."""
    assert _init("agent.example.org") == 0
    capsys.readouterr()
    assert _init("agent.example.org", env=True) == 0
    did, private = _exports(capsys.readouterr().out)
    monkeypatch.setenv("VOUCH_DID", did)
    monkeypatch.setenv("VOUCH_KEY", private)
    assert cli.cmd_sign(_sign_args('{"action":"read","target":"calendar","resource":"x"}')) == 0
    captured = capsys.readouterr()
    assert "Warning" not in captured.err
    token = captured.out.strip()
    monkeypatch.delenv("VOUCH_KEY")
    assert cli.cmd_verify(types.SimpleNamespace(token=token, key=None, json=False)) == 0
    assert "Key from your local keystore for did:web:agent.example.org" in capsys.readouterr().out


def test_init_env_with_domain_explains_hosting(temp_keystore, capsys):
    assert _init("example.org", env=True) == 0
    err = capsys.readouterr().err
    assert "https://example.org/.well-known/did.json" in err
    assert _only_identity(temp_keystore)[0]["id"] == "did:web:example.org"


def test_init_env_with_several_identities_needs_did(temp_keystore, capsys):
    assert _init() == 0
    assert _init("agent.example.org") == 0
    capsys.readouterr()
    assert _init(env=True) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "several identities are saved; choose the one to export with --did" in captured.err
    assert "did:web:agent.example.org" in captured.err
    assert _init(env=True, did="did:web:agent.example.org") == 0
    assert _exports(capsys.readouterr().out)[0] == "did:web:agent.example.org"
    assert _init(env=True, did="did:web:not-saved.example.org") == 1
    assert "no identity is saved for did:web:not-saved.example.org" in capsys.readouterr().err


def test_init_env_follows_vouch_did(temp_keystore, capsys, monkeypatch):
    assert _init() == 0
    assert _init("agent.example.org") == 0
    capsys.readouterr()
    monkeypatch.setenv("VOUCH_DID", "did:web:agent.example.org")
    assert _init(env=True) == 0
    assert _exports(capsys.readouterr().out)[0] == "did:web:agent.example.org"
    monkeypatch.setenv("VOUCH_DID", "did:web:gone.example.org")
    assert _init(env=True) == 1
    assert "VOUCH_DID is did:web:gone.example.org, but no identity is saved" in (
        capsys.readouterr().err
    )


def test_init_env_opens_a_locked_identity_with_the_passphrase(temp_keystore, capsys, monkeypatch):
    keys = generate_identity("agent.example.org")
    KeyManager().save_identity(keys, password="correct horse")
    assert _init(env=True) == 1
    captured = capsys.readouterr()
    assert captured.out == "" and "VOUCH_KEY_PASSPHRASE" in captured.err
    for name in ("VOUCH_KEY_PASSPHRASE",):
        monkeypatch.setenv(name, "correct horse")
        assert _init(env=True) == 0
        saved = KeyManager().load_identity(keys.did, "correct horse").private_key_jwk
        assert _exports(capsys.readouterr().out) == (keys.did, saved)
        monkeypatch.delenv(name)


# ---------------------------------------------------------------------------
# vouch init --domain is checked like vouch trust checks a domain
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "domain, says",
    [
        ("https://agent.example.org", "no scheme or slashes"),
        ("agent.example.org/agents", "no scheme or slashes"),
        ("did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK", "not a DID"),
        ("did:web:agent.example.org", "not a DID"),
        ("Agent.Example.org", "written in lower case: agent.example.org"),
        ("agent example.org", "holds spaces"),
        ("1.2.3.4", "not a domain name"),
        ("agent..example.org", "not a domain name"),
        ("", "not a domain name"),
        ("agent.example.org:99999", "port must be 1 to 65535"),
        ("localhost", "names this machine only, so verifiers elsewhere cannot fetch"),
        ("localhost:8443", "--domain localhost names this machine only"),
        ("dev.localhost", "--domain dev.localhost names this machine only"),
    ],
)
def test_init_refuses_a_domain_that_is_not_one(temp_keystore, capsys, domain, says):
    assert _init(domain) == 1
    captured = capsys.readouterr()
    assert says in captured.err and captured.out == ""
    assert list(temp_keystore.glob("*.json")) == []
    # The same check applies with --env and --add-post-quantum-key.
    assert _init(domain, env=True) == 1
    assert _init(domain, add_post_quantum_key=True) == 1
    assert list(temp_keystore.glob("*.json")) == []


@pytest.mark.parametrize(
    "domain, did",
    [
        ("agent.example.org", "did:web:agent.example.org"),
        ("example.org:agents:alice", "did:web:example.org:agents:alice"),
        ("agent.example.org%3A8443", "did:web:agent.example.org%3A8443"),
        # A port after a colon is written the did:web way, as `vouch trust` writes it.
        ("agent.example.org:8443", "did:web:agent.example.org%3A8443"),
        ("agent.example.org:8443:agents:alice", "did:web:agent.example.org%3A8443:agents:alice"),
    ],
)
def test_init_accepts_a_domain(temp_keystore, capsys, domain, did):
    assert _init(domain) == 0
    assert _only_identity(temp_keystore)[0]["id"] == did


@pytest.mark.parametrize("domain", ["agent.example.org", "agent.example.org:8443"])
def test_init_and_trust_make_the_same_did(temp_keystore, capsys, domain):
    from vouch.trusted_roots import normalize_root

    assert _init(domain) == 0
    assert _only_identity(temp_keystore)[0]["id"] == normalize_root(domain)


def test_init_help_says_what_the_default_is():
    import subprocess
    import sys

    out = subprocess.run(
        [sys.executable, "-m", "vouch.cli", "init", "--help"], capture_output=True, text=True
    ).stdout
    assert "did:key" in out and "example.com" not in out


# ---------------------------------------------------------------------------
# Keystore file naming and lookup for a did:key
# ---------------------------------------------------------------------------


def test_did_key_file_name_and_lookup(temp_keystore):
    assert _init() == 0
    data, path = _only_identity(temp_keystore)
    did = data["id"]
    km = KeyManager()

    assert path.name == "did-key-" + did[len("did:key:") :] + ".json"
    assert km._get_filename(did) == str(path)
    assert km.get_public_key(did) == data["public_key"]
    assert km.load_identity(did).did == did
    assert [entry["did"] for entry in km.list_identities()] == [did]
    # Another did:key is not found under this file.
    other = cli._new_did_key_identity(post_quantum=False).did
    assert km.get_public_key(other) is None


# ---------------------------------------------------------------------------
# vouch whoami
# ---------------------------------------------------------------------------


def _whoami(capsys, did=None):
    rc = cli.cmd_whoami(types.SimpleNamespace(did=did))
    captured = capsys.readouterr()
    return rc, captured.out, captured.err


def test_whoami_prints_the_saved_did_on_one_line(temp_keystore, capsys):
    assert _init() == 0
    did = _only_identity(temp_keystore)[0]["id"]
    capsys.readouterr()
    rc, out, _ = _whoami(capsys)
    assert rc == 0 and out == did + "\n"


def test_whoami_with_no_identity_says_to_run_init(temp_keystore, capsys):
    rc, out, err = _whoami(capsys)
    assert rc == 1 and out == "" and "vouch init" in err


def test_whoami_with_several_identities_lists_them(temp_keystore, capsys):
    assert _init() == 0
    assert _init("agent.example.org") == 0
    capsys.readouterr()
    rc, out, err = _whoami(capsys)
    assert rc == 1 and out == ""
    assert "did:web:agent.example.org" in err and "--did" in err


def test_whoami_takes_the_did_flag_its_refusal_suggests(temp_keystore, capsys):
    assert _init() == 0
    assert _init("agent.example.org") == 0
    capsys.readouterr()
    assert _whoami(capsys, did="did:web:agent.example.org")[:2] == (
        0,
        "did:web:agent.example.org\n",
    )
    rc, out, err = _whoami(capsys, did="did:web:not-saved.example.org")
    assert rc == 1 and out == ""
    assert "no identity is saved for did:web:not-saved.example.org" in err
    # The command line takes the flag the refusal suggests.
    assert cli.main(["whoami", "--did", "did:web:agent.example.org"]) == 0
    assert capsys.readouterr().out == "did:web:agent.example.org\n"


def test_whoami_follows_vouch_did(temp_keystore, capsys, monkeypatch):
    assert _init() == 0
    assert _init("agent.example.org") == 0
    capsys.readouterr()
    monkeypatch.setenv("VOUCH_DID", "did:web:agent.example.org")
    assert _whoami(capsys)[:2] == (0, "did:web:agent.example.org\n")
    monkeypatch.setenv("VOUCH_DID", "did:web:not-saved.example.org")
    rc, out, err = _whoami(capsys)
    assert rc == 1 and "no identity is saved" in err


def test_whoami_with_an_environment_key(temp_keystore, capsys, monkeypatch):
    keys = cli._new_did_key_identity(post_quantum=False)
    monkeypatch.setenv("VOUCH_KEY", keys.private_key_jwk)
    # Without VOUCH_DID the key's own did:key is the identity.
    assert _whoami(capsys)[:2] == (0, keys.did + "\n")
    monkeypatch.setenv("VOUCH_DID", keys.did)
    assert _whoami(capsys)[:2] == (0, keys.did + "\n")


# ---------------------------------------------------------------------------
# vouch did-document
# ---------------------------------------------------------------------------


def _did_document(capsys, did=None, out=None, post_quantum=True):
    rc = cli.cmd_did_document(types.SimpleNamespace(did=did, out=out, post_quantum=post_quantum))
    captured = capsys.readouterr()
    return rc, captured.out, captured.err


def _serve(monkeypatch, document):
    """Serve ``document`` as the did:web resolver would fetch it."""
    parsed = DIDDocument.from_json(document)
    monkeypatch.setattr("vouch.did.web._fetch_document", lambda did, timeout, verify_ssl: parsed)


def _signed_by(did, hybrid=False):
    keys = KeyManager().load_identity(did)
    signer = Signer(private_key=keys.private_key_jwk, did=did, mldsa_keypair=keys.mldsa_keypair())
    intent = {"action": "read", "target": "calendar", "resource": "calendar/alice"}
    return signer.sign_post_quantum(intent) if hybrid else signer.sign(intent, post_quantum=False)


def _method_ids(document_text):
    return [vm["id"] for vm in json.loads(document_text)["verificationMethod"]]


def test_did_document_lists_the_signing_key(temp_keystore, capsys):
    assert _init("agent.example.org") == 0
    capsys.readouterr()
    rc, out, err = _did_document(capsys, post_quantum=False)
    assert rc == 0
    document = json.loads(out)
    did = "did:web:agent.example.org"
    keys = KeyManager().load_identity(did)

    assert document["id"] == did
    assert _method_ids(out) == [f"{did}#key-1"]
    assert "Host it at: https://agent.example.org/.well-known/did.json" in err
    # The verifier reads from it the same Ed25519 key that signs.
    parsed = DIDDocument.from_json(document)
    raw = parsed.assertion_key(did, f"{did}#key-1", "Ed25519")
    expected = json.loads(keys.public_key_jwk)["x"]
    assert base64.urlsafe_b64encode(raw).decode().rstrip("=") == expected
    assert not parsed.publishes_mldsa_assertion_key(did)


@pytest.mark.post_quantum_default
def test_hosted_did_document_verifies_what_vouch_sign_makes(temp_keystore, capsys, monkeypatch):
    assert _init("agent.example.org") == 0
    capsys.readouterr()
    rc, out, _ = _did_document(capsys)
    _serve(monkeypatch, json.loads(out))
    assert cli.cmd_sign(_sign_args('{"action":"read","target":"calendar","resource":"x"}')) == 0
    credential = json.loads(capsys.readouterr().out)
    assert [p["cryptosuite"] for p in credential["proof"]] == ["eddsa-jcs-2022", "mldsa44-jcs-2024"]
    valid, passport = resolve_and_verify(credential, replay_store=False)
    assert valid and passport.issuer == "did:web:agent.example.org"


@pytest.mark.post_quantum_default
def test_did_document_with_the_post_quantum_key(temp_keystore, capsys, monkeypatch):
    assert _init("agent.example.org") == 0
    capsys.readouterr()
    did = "did:web:agent.example.org"
    rc, out, err = _did_document(capsys, post_quantum=True)
    assert rc == 0
    assert _method_ids(out) == [f"{did}#key-1", f"{did}#key-2"]
    parsed = DIDDocument.from_json(json.loads(out))
    keys = KeyManager().load_identity(did)
    assert parsed.get_mldsa_public_key_multibase(f"{did}#key-2") == (
        keys.key_for(MLDSA44).public_key
    )
    assert "require a post-quantum proof" in err

    # Verifiers then take credentials with both proofs, and refuse the others.
    _serve(monkeypatch, json.loads(out))
    assert resolve_and_verify(_signed_by(did, hybrid=True), replay_store=False)[0]
    outcome = resolve_and_verify(_signed_by(did), replay_store=False)
    assert not outcome[0] and outcome.reason == "a post-quantum proof is required"
    # The document publishes the ML-DSA key, so the opt-out does not help.
    outcome = resolve_and_verify(_signed_by(did), replay_store=False, require_post_quantum=False)
    assert not outcome[0]


@pytest.mark.post_quantum_default
def test_vouch_did_document_lists_the_post_quantum_key_by_default(temp_keystore, capsys):
    assert _init("agent.example.org") == 0
    capsys.readouterr()
    did = "did:web:agent.example.org"
    assert cli.main(["did-document"]) == 0
    assert _method_ids(capsys.readouterr().out) == [f"{did}#key-1", f"{did}#key-2"]
    assert cli.main(["did-document", "--no-post-quantum"]) == 0
    assert _method_ids(capsys.readouterr().out) == [f"{did}#key-1"]


def test_did_document_writes_a_file(temp_keystore, capsys, tmp_path):
    assert _init("agent.example.org") == 0
    capsys.readouterr()
    target = tmp_path / "did.json"
    rc, out, _ = _did_document(capsys, out=str(target), post_quantum=False)
    assert rc == 0
    assert json.loads(target.read_text())["id"] == "did:web:agent.example.org"
    assert "written to" in out and "/.well-known/did.json" in out


def test_did_document_for_a_did_key_needs_nothing(temp_keystore, capsys):
    assert _init() == 0
    capsys.readouterr()
    rc, out, err = _did_document(capsys)
    assert rc == 0 and out == "" and "nothing to host" in err


def test_did_document_post_quantum_key_of_a_locked_identity(temp_keystore, capsys, monkeypatch):
    keys = generate_identity("agent.example.org", post_quantum=True)
    KeyManager().save_identity(keys, password="correct horse")
    rc, out, err = _did_document(capsys, post_quantum=False)
    assert rc == 0 and _method_ids(out) == ["did:web:agent.example.org#key-1"]

    rc, out, err = _did_document(capsys, post_quantum=True)
    assert rc == 1 and out == "" and "VOUCH_KEY_PASSPHRASE" in err

    monkeypatch.setenv("VOUCH_KEY_PASSPHRASE", "correct horse")
    rc, out, _ = _did_document(capsys, post_quantum=True)
    assert _method_ids(out) == [
        "did:web:agent.example.org#key-1",
        "did:web:agent.example.org#key-2",
    ]


def test_did_document_post_quantum_without_the_key(temp_keystore, capsys):
    KeyManager().save_identity(generate_identity("agent.example.org"))
    rc, out, err = _did_document(capsys, post_quantum=True)
    assert rc == 1 and out == "" and "--add-post-quantum-key" in err


def test_did_document_with_no_identity(temp_keystore, capsys):
    rc, _, err = _did_document(capsys)
    assert rc == 1 and "vouch init" in err


# ---------------------------------------------------------------------------
# --add-post-quantum-key on a did:key
# ---------------------------------------------------------------------------


def _saved_did_key_without_pq():
    keys = cli._new_did_key_identity(post_quantum=False)
    KeyManager().save_identity(keys)
    return keys.did


@pytest.mark.parametrize("name_it", [True, False])
def test_add_post_quantum_key_to_a_did_key(temp_keystore, capsys, name_it):
    did = _saved_did_key_without_pq()
    assert KeyManager().load_identity(did).key_for(MLDSA44) is None
    rc = _init(did=did if name_it else None, add_post_quantum_key=True)
    assert rc == 0
    assert KeyManager().load_identity(did).key_for(MLDSA44) is not None
    assert "Added a post-quantum key" in capsys.readouterr().out


def test_add_post_quantum_key_with_nothing_saved(temp_keystore, capsys):
    assert _init(add_post_quantum_key=True) == 1
    assert "nothing to add a key to" in capsys.readouterr().err
    assert list(temp_keystore.glob("*.json")) == []


def test_add_post_quantum_key_with_several_saved_needs_did(temp_keystore, capsys):
    _saved_did_key_without_pq()
    _saved_did_key_without_pq()
    assert _init(add_post_quantum_key=True) == 1
    assert "--did" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# sign, delegate, verify and the sidecar with the saved did:key
# ---------------------------------------------------------------------------


def _sign_args(message, **extra):
    args = {
        "message": message,
        "json": True,
        "key": None,
        "did": None,
        "valid_for": None,
        "header": False,
        "parent": None,
    }
    args.update(extra)
    return types.SimpleNamespace(**args)


def test_sign_and_verify_with_the_saved_did_key(temp_keystore, capsys, tmp_path):
    assert _init() == 0
    did = _only_identity(temp_keystore)[0]["id"]
    capsys.readouterr()
    intent = {"action": "read", "target": "calendar", "resource": "calendar/alice"}
    assert cli.cmd_sign(_sign_args(json.dumps(intent))) == 0
    credential = json.loads(capsys.readouterr().out)
    assert credential["issuer"] == did

    # A verifier with no keystore entry and no network reads the key from the
    # DID, once it names that DID.
    valid, passport = resolve_and_verify(
        credential, trusted_root=[did], allow_did_resolution=False, replay_store=False
    )
    assert valid and passport.issuer == did


def test_delegate_and_sign_under_a_did_key_grant(temp_keystore, capsys, tmp_path):
    company = cli._new_did_key_identity(post_quantum=False)
    agent = cli._new_did_key_identity(post_quantum=False)
    KeyManager().save_identity(company)
    grant_path = tmp_path / "grant.json"
    args = types.SimpleNamespace(
        to=agent.did,
        action="read,update",
        target="calendar",
        resource="calendar/alice",
        parent=None,
        valid_for="8h",
        out=str(grant_path),
        status_list=None,
        new_list=False,
        key=None,
        did=None,
    )
    assert cli.cmd_delegate(args) == 0
    grant = json.loads(grant_path.read_text())
    assert grant["issuer"] == company.did

    leaf = Signer(private_key=agent.private_key_jwk, did=agent.did).sign(
        {"action": "read", "target": "calendar", "resource": "calendar/alice/today"},
        parent_credential=grant,
    )
    valid, _ = resolve_and_verify(leaf, trusted_root=[company.did], replay_store=False)
    assert valid
    valid, _ = resolve_and_verify(leaf, trusted_root=[], replay_store=False)
    assert not valid


@pytest.mark.post_quantum_default
def test_sidecar_signs_as_the_saved_did_key(temp_keystore, tmp_path, capsys):
    assert _init() == 0
    did = _only_identity(temp_keystore)[0]["id"]
    home = _go_sidecar.home_with_keystore(str(tmp_path / "home"), str(temp_keystore))
    with _go_sidecar.running([], home) as url:
        health = _go_sidecar.get(url, "/health")
        mldsa = _go_sidecar.get(url, "/pubkey")["mldsa"]["publicKeyMultibase"]
        status, credential = _go_sidecar.post(
            url,
            "/sign",
            {"intent": {"action": "read", "target": "calendar", "resource": "calendar/alice"}},
        )
    assert health["did"] == did and health["key"] == "keystore"
    assert health["postQuantumKey"] == "saved"  # the post-quantum key vouch init saved
    assert status == 200
    # The key the sidecar published is the one vouch init saved.
    assert mldsa == KeyManager().load_identity(did).key_for(MLDSA44).public_key
    # A did:key names only the Ed25519 key, so the ML-DSA key is handed over.
    valid, passport = resolve_and_verify(
        credential,
        trusted_root=[did],
        mldsa_public_key=mldsa,
        allow_did_resolution=False,
        replay_store=False,
    )
    assert valid and passport.issuer == did


# ---------------------------------------------------------------------------
# vouch.AgentIdentity() persistence
# ---------------------------------------------------------------------------


@pytest.fixture
def no_vault(monkeypatch):
    """A computer with no OS vault."""
    monkeypatch.setenv("VOUCH_VAULT", "none")


def test_agent_with_a_password_saves_a_locked_file(temp_keystore, no_vault):
    agent = vouch.AgentIdentity(password="correct horse")
    km = KeyManager()
    assert km.is_locked(agent.did)
    assert km.load_identity(agent.did, "correct horse").did == agent.did


def test_agent_with_vouch_key_passphrase_saves_a_file_when_there_is_no_vault(
    temp_keystore, no_vault, monkeypatch
):
    monkeypatch.setenv("VOUCH_KEY_PASSPHRASE", "correct horse")
    agent = vouch.AgentIdentity()
    assert KeyManager().is_locked(agent.did)


def test_agent_with_no_vault_and_no_password_keeps_the_identity_in_memory(
    temp_keystore, no_vault, caplog
):
    with caplog.at_level(logging.WARNING, logger="vouch.agent"):
        agent = vouch.AgentIdentity()
    assert KeyManager().list_identities() == []
    assert "in memory only" in caplog.text and agent.did in caplog.text
    assert "no OS vault" in caplog.text


def test_agent_saved_with_the_vault_is_found_by_whoami(temp_keystore, capsys):
    agent = vouch.AgentIdentity()
    assert os.path.basename(KeyManager()._get_filename(agent.did)).startswith("did-key-")
    assert not KeyManager().is_locked(agent.did)
    rc, out, _ = _whoami(capsys)
    assert rc == 0 and out == agent.did + "\n"


# ---------------------------------------------------------------------------
# What vouch init prints next
# ---------------------------------------------------------------------------


def _printed_snippet(out):
    """The sign_tools() lines vouch init prints, as a script."""
    lines = out.splitlines()
    start = next(i for i, line in enumerate(lines) if "from vouch import sign_tools" in line)
    code = []
    for line in lines[start:]:
        if line and not line.startswith("    "):
            break
        code.append(line[4:])
    return "\n".join(code).strip() + "\n"


def test_init_prints_a_protect_snippet_that_runs(temp_keystore, capsys, tmp_path):
    import subprocess
    import sys

    assert _init() == 0
    out = capsys.readouterr().out
    did = _only_identity(temp_keystore)[0]["id"]
    assert "vouch.json" not in out
    assert "(sign_tools() finds this identity in your keystore: no wiring needed)" in out
    script = tmp_path / "snippet.py"
    script.write_text(_printed_snippet(out))
    # The snippet, as printed, signs as the saved identity.
    keystore_home = tmp_path / "home"
    (keystore_home / ".vouch").mkdir(parents=True)
    (keystore_home / ".vouch" / "keys").symlink_to(temp_keystore)
    env = {
        k: v for k, v in os.environ.items() if not (k.startswith("VOUCH_") and k != "VOUCH_VAULT")
    }
    env.update(HOME=str(keystore_home), USERPROFILE=str(keystore_home))
    env["PYTHONPATH"] = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    result = subprocess.run(
        [sys.executable, str(script)], env=env, capture_output=True, text=True, timeout=60
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == did


def test_printed_snippet_with_several_identities_names_the_problem(temp_keystore, capsys, tmp_path):
    import subprocess
    import sys

    assert _init() == 0
    capsys.readouterr()
    assert _init("agent.example.org") == 0
    out = capsys.readouterr().out
    script = tmp_path / "snippet.py"
    script.write_text(_printed_snippet(out))
    keystore_home = tmp_path / "home"
    (keystore_home / ".vouch").mkdir(parents=True)
    (keystore_home / ".vouch" / "keys").symlink_to(temp_keystore)
    env = {
        k: v for k, v in os.environ.items() if not (k.startswith("VOUCH_") and k != "VOUCH_VAULT")
    }
    env.update(HOME=str(keystore_home), USERPROFILE=str(keystore_home))
    env["PYTHONPATH"] = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    result = subprocess.run(
        [sys.executable, str(script)], env=env, capture_output=True, text=True, timeout=60
    )
    # With no VOUCH_DID the call is refused, not run unsigned, and the
    # refusal names the fix.
    assert result.returncode != 0
    assert "SigningRefusedError: search was not run: it could not be signed (" in result.stderr
    assert "set VOUCH_DID to the one to sign as" in result.stderr


def test_printed_snippet_after_a_locked_init_names_the_one_step(
    temp_keystore, capsys, tmp_path, monkeypatch
):
    """`vouch init` saved the identity locked with a passphrase. The note
    under the snippet says to set VOUCH_KEY_PASSPHRASE, and with it set the
    snippet runs as printed. Without it, the refusal says the call could not
    be signed, and why."""
    import subprocess
    import sys

    monkeypatch.setenv("VOUCH_VAULT", "none")
    monkeypatch.setenv("VOUCH_KEY_PASSPHRASE", "correct horse")
    assert _init() == 0
    monkeypatch.delenv("VOUCH_KEY_PASSPHRASE")
    out = capsys.readouterr().out
    did = _only_identity(temp_keystore)[0]["id"]
    assert "locked with a passphrase, so set VOUCH_KEY_PASSPHRASE first" in out
    assert "no wiring needed" not in out
    script = tmp_path / "snippet.py"
    script.write_text(_printed_snippet(out))
    keystore_home = tmp_path / "home"
    (keystore_home / ".vouch").mkdir(parents=True)
    (keystore_home / ".vouch" / "keys").symlink_to(temp_keystore)
    env = {
        k: v for k, v in os.environ.items() if not (k.startswith("VOUCH_") and k != "VOUCH_VAULT")
    }
    env.update(HOME=str(keystore_home), USERPROFILE=str(keystore_home))
    env["PYTHONPATH"] = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    def run(**more):
        return subprocess.run(
            [sys.executable, str(script)],
            env={**env, **more},
            capture_output=True,
            text=True,
            timeout=60,
        )

    unlocked = run(VOUCH_KEY_PASSPHRASE="correct horse")
    assert unlocked.returncode == 0, unlocked.stderr
    assert unlocked.stdout.strip() == did
    locked = run()
    assert locked.returncode != 0
    assert "search was not run: it could not be signed (" in locked.stderr
    assert "there is no identity" not in locked.stderr
    assert "VOUCH_KEY_PASSPHRASE" in locked.stderr


def test_init_with_several_identities_names_this_one_in_its_commands(temp_keystore, capsys):
    assert _init() == 0
    capsys.readouterr()
    assert _init("agent.example.org") == 0
    out = capsys.readouterr().out
    did = "did:web:agent.example.org"
    assert "vouch.json" not in out
    assert "Public key: " in out
    assert f"Make the file with: vouch did-document --did {did} --out did.json" in out
    assert "Several identities are saved, so commands name this one with --did:" in out
    assert f"vouch whoami --did {did}" in out
    assert f'vouch sign --did {did} "hello"' in out
    assert f"vouch delegate --did {did} --to <DID>" in out
    assert f"set VOUCH_DID={did} first" in out
    assert "no wiring needed" not in out


def test_init_with_no_vault_names_the_exact_command_to_run(
    temp_keystore, no_vault, monkeypatch, capsys
):
    monkeypatch.delenv("VOUCH_DIR", raising=False)
    assert _init(argv_given=["init", "--yes"]) == 1
    err = capsys.readouterr().err
    assert "`vouch init --yes --no-passphrase`" in err
    assert "VOUCH_KEY_PASSPHRASE" in err
    assert list(temp_keystore.glob("*.json")) == []


def test_init_with_no_vault_keeps_vouch_dir_in_the_command(
    temp_keystore, no_vault, monkeypatch, capsys, tmp_path
):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("VOUCH_DIR", "alice")
    assert _init(argv_given=["init", "--yes"]) == 1
    assert "`VOUCH_DIR=alice vouch init --yes --no-passphrase`" in capsys.readouterr().err
