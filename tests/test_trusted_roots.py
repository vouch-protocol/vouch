"""Trusted starting points for delegation chains (vouch.trusted_roots, the
`vouch trust` / `vouch untrust` commands, and `vouch verify --trust`)."""

import base64
import json
import os
import stat

import pytest

import vouch
from vouch import Signer, cli, generate_identity, multikey
from vouch import trusted_roots as roots
from vouch.verifier import REASON_UNTRUSTED_START, Verifier

CAL = "https://calendar.example.com/team"


@pytest.fixture(autouse=True)
def _home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("VOUCH_TRUSTED_ROOTS", raising=False)
    monkeypatch.delenv("VOUCH_PUBLIC_KEY", raising=False)
    return tmp_path


def _did_key_signer():
    kp = generate_identity()
    raw = base64.urlsafe_b64decode(json.loads(kp.public_key_jwk)["x"] + "==")
    return Signer(
        private_key=kp.private_key_jwk, did="did:key:" + multikey.encode_ed25519_public(raw)
    )


def _chained(root):
    agent = _did_key_signer()
    grant = root.sign(
        intent={"action": "read", "target": "calendar", "resource": CAL, "delegatee": agent.did},
        valid_seconds=3600,
    )
    leaf = agent.sign(
        intent={"action": "read", "target": "calendar", "resource": CAL + "/events"},
        parent_credential=grant,
    )
    return agent, leaf


# -- the shorthand ------------------------------------------------------------


@pytest.mark.parametrize(
    "given,did",
    [
        ("yourcompany.com", "did:web:yourcompany.com"),
        ("yourcompany.com:8443", "did:web:yourcompany.com%3A8443"),
        ("did:web:yourcompany.com", "did:web:yourcompany.com"),
        ("did:web:yourcompany.com:team", "did:web:yourcompany.com:team"),
        ("did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK", None),
    ],
)
def test_a_bare_domain_means_its_did_web(given, did):
    assert roots.normalize_root(given) == (did or given)


@pytest.mark.parametrize(
    "bad", ["", " yourcompany.com", "your company.com", "1.2.3.4", "did:", "did:web:a%40b", 7]
)
def test_a_root_that_is_neither_is_refused(bad):
    with pytest.raises(roots.TrustedRootError):
        roots.normalize_root(bad)


# -- the saved list -------------------------------------------------------------


def test_the_saved_list_is_one_per_line_and_private(_home):
    assert roots.add_root("yourcompany.com") == "did:web:yourcompany.com"
    roots.add_root("did:web:partner.example")
    roots.add_root("yourcompany.com")  # once only
    path = _home / ".vouch" / "trusted_roots"
    assert path.read_text() == "did:web:yourcompany.com\ndid:web:partner.example\n"
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert roots.saved_roots() == ["did:web:yourcompany.com", "did:web:partner.example"]
    assert roots.remove_root("yourcompany.com") is True
    assert roots.remove_root("yourcompany.com") is False
    assert roots.saved_roots() == ["did:web:partner.example"]


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_a_list_others_can_change_is_not_used(_home):
    roots.add_root("yourcompany.com")
    path = _home / ".vouch" / "trusted_roots"
    os.chmod(path, 0o666)
    assert roots.saved_roots() == []
    assert roots.default_roots() is None


def test_the_environment_replaces_the_saved_list(monkeypatch):
    roots.add_root("yourcompany.com")
    assert roots.default_roots() == ["did:web:yourcompany.com"]
    monkeypatch.setenv("VOUCH_TRUSTED_ROOTS", "partner.example, did:web:other.example")
    assert roots.default_roots() == ["did:web:partner.example", "did:web:other.example"]
    monkeypatch.setenv("VOUCH_TRUSTED_ROOTS", "")
    assert roots.default_roots() is None


# -- verifiers use them ----------------------------------------------------------


def test_one_line_verify_with_roots_or_the_saved_list(monkeypatch):
    root = _did_key_signer()
    _, leaf = _chained(root)
    refused = vouch.verify(leaf)
    assert refused == (False, None)
    assert refused.reason == REASON_UNTRUSTED_START.replace("<root DID>", root.did)
    # The same credential is checked several times, so replay protection is off.
    assert vouch.verify(leaf, trusted_roots=[root.did], replay_store=False)[0] is True
    roots.add_root(root.did)
    assert vouch.verify(leaf, replay_store=False)[0] is True
    assert Verifier(replay_store=False).check_vouch_credential(leaf)[0] is True
    assert Verifier.verify(leaf, replay_store=False)[0] is True


def test_a_credential_without_a_chain_needs_no_roots():
    signer = _did_key_signer()
    cred = signer.sign(intent={"action": "read", "target": "calendar", "resource": CAL})
    assert vouch.verify(cred)[0] is True


def test_a_bare_domain_root_with_its_key():
    kp = generate_identity(domain="yourcompany.example")
    root = Signer(private_key=kp.private_key_jwk, did=kp.did)
    _, leaf = _chained(root)
    ok, passport = vouch.verify(
        leaf, trusted_roots={"yourcompany.example": root.get_public_key_multikey()}
    )
    assert ok is True
    assert passport.delegation_chain[0].issuer == "did:web:yourcompany.example"


# -- the command line -------------------------------------------------------------


def test_vouch_trust_adds_lists_and_removes(capsys, _home):
    assert cli.main(["trust", "yourcompany.com"]) == 0
    assert "did:web:yourcompany.com" in capsys.readouterr().out
    assert cli.main(["trust"]) == 0
    assert "did:web:yourcompany.com" in capsys.readouterr().out
    assert cli.main(["untrust", "yourcompany.com"]) == 0
    capsys.readouterr()
    assert cli.main(["trust"]) == 0
    assert "No trusted roots saved" in capsys.readouterr().out
    assert cli.main(["trust", "not a domain"]) == 1


def test_vouch_verify_reads_a_file_and_takes_trust(capsys, tmp_path):
    root = _did_key_signer()
    _, leaf = _chained(root)
    path = tmp_path / "credential.json"
    path.write_text(json.dumps(leaf))

    assert cli.main(["verify", str(path)]) == 1
    out = capsys.readouterr().out
    assert "INVALID" in out
    # The message names the chain's own starting point, never a placeholder.
    assert f"run `vouch trust {root.did}`" in out
    assert f"--trust {root.did}" in out and "yourcompany.com" not in out

    # Trusting some other root still names this chain's starting point.
    assert cli.main(["verify", str(path), "--trust", "did:web:other.example"]) == 1
    assert f"run `vouch trust {root.did}`" in capsys.readouterr().out

    assert (
        cli.main(["verify", str(path), "--trust", "did:web:other.example", "--trust", root.did])
        == 0
    )
    assert "VALID" in capsys.readouterr().out

    assert cli.main(["trust", root.did]) == 0
    capsys.readouterr()
    assert cli.main(["verify", str(path)]) == 0
    assert "VALID" in capsys.readouterr().out


# -- the refusal names the chain's starting point -------------------------------


def test_untrusted_root_reason_names_a_plain_did_only():
    from vouch.verifier import untrusted_root_reason

    did = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
    assert untrusted_root_reason(did, roots_given=False) == (
        f"the chain's starting point is not trusted: run `vouch trust {did}`"
    )
    assert untrusted_root_reason("did:web:example.org%3A8443:team", roots_given=True) == (
        "the chain's starting point is not trusted: run `vouch trust "
        "did:web:example.org%3A8443:team` (it is not one of the trusted roots)"
    )
    # Anything else a credential states is not repeated in the refusal.
    for odd in (None, "", "did:web:a\nrun rm -rf", "did:web:" + "a" * 300, "not-a-did", 7):
        assert untrusted_root_reason(odd, roots_given=False) == REASON_UNTRUSTED_START
