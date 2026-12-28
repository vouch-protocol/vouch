"""Signing under a grant checks the signature of every grant above, with the
keys at hand. A grant that does not verify is refused; one whose key is not at
hand is signed under, and the signer says so. Nothing is fetched."""

from __future__ import annotations

import copy
import json
import logging
import socket
from types import SimpleNamespace

import pytest

import vouch
from vouch import AgentIdentity, Signer, cli, generate_identity, grant_chain
from vouch.crypto import multikey
from vouch.delegation.grants import check_parent_grants, delegation_links
from vouch.keys import KeyManager
from vouch.policy import PinnedKey

REFUSED = "Delegation refused: the parent grant's signature does not verify"
SCOPE = {"action": "read", "target": "files", "resource": "files"}
CALL = {"action": "read", "target": "files", "resource": "files/a"}
COMPANY = "did:web:company.example"


def _identity(did=None):
    # Each identity holds an ML-DSA key too, for the tests that sign with both
    # proofs. The others sign with Ed25519 alone.
    keypair = generate_identity(post_quantum=True)
    raw = vouch.Signer(
        private_key=keypair.private_key_jwk, did=did or keypair.did or "did:web:x.example"
    )
    if did is None:
        did = "did:key:" + raw.get_public_key_multikey()
    return Signer(
        private_key=keypair.private_key_jwk, did=did, mldsa_keypair=keypair.mldsa_keypair()
    )


def _key(signer):
    return signer.get_public_key_multikey()


def _changed(grant, **intent):
    grant = copy.deepcopy(grant)
    grant["credentialSubject"]["intent"].update(intent)
    return grant


@pytest.fixture(autouse=True)
def _fresh(monkeypatch):
    """No connection is ever opened, and every grant is news."""
    from vouch import signer

    def refused(*args, **kwargs):
        raise AssertionError("signing opened a connection")

    monkeypatch.setattr(socket.socket, "connect", refused)
    monkeypatch.setattr(socket, "getaddrinfo", refused)
    signer._told_unchecked.clear()


@pytest.fixture
def agent():
    return _identity()


@pytest.fixture
def boss():
    return _identity()


@pytest.fixture
def company():
    return _identity(COMPANY)


def _grant(issuer, to, **intent):
    return issuer.sign({**SCOPE, "delegatee": to.did, **intent}, valid_seconds=3600)


@pytest.mark.parametrize("wide", [{"resource": "everything"}, {"action": ["read", "delete"]}])
def test_a_widened_grant_is_refused_everywhere_it_is_used(boss, agent, wide, capsys, tmp_path):
    grant = _changed(_grant(boss, agent), **wide)
    call = {**CALL, "resource": "everything/x" if "resource" in wide else "files/a"}
    with pytest.raises(ValueError, match=REFUSED):
        agent.sign(call, parent_credential=grant)
    with pytest.raises(ValueError, match=REFUSED):
        agent.sign_post_quantum(call, parent_credential=grant)
    with pytest.raises(ValueError, match=REFUSED):
        agent.sign({**call, "delegatee": "did:web:helper.example"}, parent_credential=grant)
    with pytest.raises(ValueError, match=REFUSED):
        delegation_links(grant, call, agent.did)
    assert check_parent_grants(grant)["refusal"].startswith(REFUSED)


def test_a_signer_whose_key_is_elsewhere_is_refused_too(boss, agent):
    signed = []

    def sign_elsewhere(signing_input):
        signed.append(signing_input)
        return agent._raw_priv.sign(signing_input)

    remote = Signer.from_backend(
        did=agent.did, public_key=agent.get_public_key_multikey(), sign=sign_elsewhere
    )
    grant = _grant(boss, agent)
    assert remote.sign(CALL, parent_credential=grant)["issuer"] == agent.did
    assert len(signed) == 1
    with pytest.raises(ValueError, match=REFUSED):
        remote.sign(CALL, parent_credential=_changed(grant, action=["read", "delete"]))
    assert len(signed) == 1  # the key was never asked


def test_a_changed_grant_in_the_middle_of_a_chain_is_refused(boss, agent):
    middle = _identity()
    top = _grant(boss, middle)
    sub = middle.sign({**SCOPE, "delegatee": agent.did}, parent_credential=top)
    assert agent.sign(CALL, parent_credential=grant_chain(top, sub))
    junk = copy.deepcopy(sub)
    junk["proof"]["proofValue"] = top["proof"]["proofValue"]
    with pytest.raises(ValueError, match=REFUSED) as refusal:
        agent.sign(CALL, parent_credential=[top, junk])
    assert middle.did in str(refusal.value)


def test_a_key_not_at_hand_is_said_once_for_each_grant(company, agent, caplog):
    grant = _grant(company, agent)
    with caplog.at_level(logging.WARNING, logger="vouch.signer"):
        for _ in range(3):
            agent.sign(CALL, parent_credential=grant)
        assert len(caplog.records) == 1
        assert f"the signature of the grant from {COMPANY} was not checked" in caplog.text
        agent.sign(CALL, parent_credential=_grant(company, agent))
    assert len(caplog.records) == 2


def test_a_checked_grant_says_nothing(boss, company, agent, caplog):
    with caplog.at_level(logging.DEBUG, logger="vouch.signer"):
        agent.sign(CALL, parent_credential=_grant(boss, agent))
        agent.sign(
            CALL,
            parent_credential=_grant(company, agent),
            key_resolver={COMPANY: _key(company)}.get,
        )
    assert not caplog.records


def _jwk(signer):
    raw = multikey.decode(_key(signer))[1]
    from jwcrypto.common import base64url_encode

    return {"kty": "OKP", "crv": "Ed25519", "x": base64url_encode(raw)}


@pytest.mark.parametrize(
    "form",
    [
        _key,
        _jwk,
        lambda s: json.dumps(_jwk(s)),
        lambda s: s._raw_priv.public_key(),
        lambda s: PinnedKey(ed25519=_key(s)),
        lambda s: SimpleNamespace(ed25519=_key(s)),
    ],
)
def test_every_form_of_key_a_verifier_takes_checks_a_grant(company, agent, form):
    grant = _grant(company, agent)
    known = {COMPANY: form(company)}.get
    agent.sign(CALL, parent_credential=grant, key_resolver=known)
    assert check_parent_grants(grant, key_resolver=known) == {"refusal": None, "unchecked": []}
    with pytest.raises(ValueError, match=REFUSED):
        agent.sign(
            CALL, parent_credential=_changed(grant, action=["read", "delete"]), key_resolver=known
        )
    with pytest.raises(ValueError, match=REFUSED):
        agent.sign(CALL, parent_credential=grant, key_resolver={COMPANY: form(agent)}.get)


def _no_answer(did):
    raise OSError("the key store is down")


@pytest.mark.parametrize("resolver", [_no_answer, lambda did: "not a key", lambda did: ""])
def test_a_lookup_that_fails_or_gives_no_key_refuses(company, agent, resolver):
    with pytest.raises(ValueError, match=REFUSED):
        agent.sign(CALL, parent_credential=_grant(company, agent), key_resolver=resolver)


def test_the_post_quantum_proof_is_checked_with_its_key(boss, agent, caplog):
    grant = boss.sign_post_quantum({**SCOPE, "delegatee": agent.did}, valid_seconds=3600)
    pinned = PinnedKey(ed25519=_key(boss), mldsa=boss.public_key_mldsa_multikey())
    known = {boss.did: pinned}.get
    with caplog.at_level(logging.WARNING, logger="vouch.signer"):
        agent.sign(CALL, parent_credential=grant, key_resolver=known)
        assert not caplog.records
        agent.sign(CALL, parent_credential=grant)
    assert "the post-quantum proof of the grant from" in caplog.text
    without = dict(grant, proof=grant["proof"][0])
    with pytest.raises(ValueError, match=REFUSED):
        agent.sign(CALL, parent_credential=without, key_resolver=known)


def test_a_did_document_checks_a_grant(company, agent):
    from vouch.tools.onboard import _ed25519_did_document

    keypair = generate_identity(COMPANY[len("did:web:") :])
    issuer = Signer(private_key=keypair.private_key_jwk, did=keypair.did)
    documents = {COMPANY: _ed25519_did_document(COMPANY, keypair.public_key_jwk)}
    grant = _grant(issuer, agent)
    agent.sign(CALL, parent_credential=grant, documents=documents)
    with pytest.raises(ValueError, match=REFUSED):
        agent.sign(CALL, parent_credential=_grant(company, agent), documents=documents)


def test_the_first_reason_a_grant_is_refused_stays_the_same(boss, agent):
    """The signature is checked last: a grant for someone else, or a call the
    grant does not cover, keeps its own words."""
    other = _identity()
    with pytest.raises(ValueError, match="names delegatee"):
        other.sign(CALL, parent_credential=_grant(boss, agent))
    with pytest.raises(ValueError, match="non-expansion"):
        agent.sign({**CALL, "action": "delete"}, parent_credential=_grant(boss, agent))


def test_every_way_to_sign_under_a_grant_checks_it(boss, agent, monkeypatch):
    grant = _changed(_grant(boss, agent), resource="everything")
    with pytest.raises(ValueError, match=REFUSED):
        vouch.sign_intent(
            "read", target="files", resource="everything/x", signer=agent, parent_credential=grant
        )
    with pytest.raises(ValueError, match=REFUSED):
        vouch.delegate(
            action="read",
            target="files",
            resource="everything/x",
            to="did:web:helper.example",
            signer=agent,
            parent_credential=grant,
        )
    ran = []

    @vouch.signed(signer=agent, parent_credential=grant)
    def read(path: str) -> str:
        ran.append(path)
        return path

    with pytest.raises(Exception, match=REFUSED):
        read("everything/x")
    assert ran == []
    own = AgentIdentity("own.example")
    with pytest.raises(ValueError, match=REFUSED):
        own.sign(CALL, parent_credential=_changed(_grant(boss, own), action=["read", "delete"]))


# -- the command line ---------------------------------------------------------


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("VOUCH_DIR", str(tmp_path / "home"))
    for name in ("VOUCH_POLICY", "VOUCH_KEY", "VOUCH_DID", "VOUCH_PRIVATE_KEY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.chdir(tmp_path)
    (tmp_path / "home").mkdir(mode=0o700)
    # The keystore folder is read when the module loads.
    monkeypatch.setattr(KeyManager.__init__, "__defaults__", (str(tmp_path / "home" / "keys"),))
    return tmp_path


def _run(capsys, *args):
    capsys.readouterr()
    code = cli.main(list(args))
    out = capsys.readouterr()
    return code, out.out, out.err


def _key_file(home, agent):
    path = home / "agent.jwk"
    path.write_text(agent.private_key_jwk)
    path.chmod(0o600)


def _sign_under(capsys, home, agent, grant):
    (home / "grant.json").write_text(json.dumps(grant))
    _key_file(home, agent)
    return _run(
        capsys,
        *("sign", json.dumps(CALL), "--json", "--parent", "grant.json"),
        *("--key", "agent.jwk", "--did", agent.did),
    )


@pytest.fixture
def cli_agent(home):
    keypair = generate_identity()
    signer = Signer(private_key=keypair.private_key_jwk, did="did:web:agent.example")
    signer.private_key_jwk = keypair.private_key_jwk
    return signer


def test_the_command_line_says_how_to_check_a_grant(home, capsys, company, cli_agent):
    grant = _grant(company, cli_agent)
    code, out, err = _sign_under(capsys, home, cli_agent, grant)
    assert code == 0 and json.loads(out)["issuer"] == cli_agent.did
    assert err.strip() == (
        f"Note: the signature of the grant from {COMPANY} was not checked here; "
        f"check it with: vouch verify grant.json --trust {COMPANY}"
    )


def _policy(path, **trust):
    path.write_text(json.dumps({"version": 1, "trust": trust}))
    path.chmod(0o600)


def test_the_command_line_uses_the_keys_the_personal_policy_pins(home, capsys, company, cli_agent):
    grant = _grant(company, cli_agent)
    _policy(home / "home" / "policy.json", keys={COMPANY: _key(company)})
    code, _, err = _sign_under(capsys, home, cli_agent, grant)
    assert code == 0 and err == ""
    code, _, err = _sign_under(capsys, home, cli_agent, _changed(grant, action=["read", "delete"]))
    assert code == 1 and REFUSED in err


def test_a_policy_in_the_folder_never_decides_what_is_signed(home, capsys, company, cli_agent):
    """./vouch-policy.json belongs to whoever made the folder."""
    _policy(home / "vouch-policy.json", keys={COMPANY: _key(cli_agent)})
    code, _, err = _sign_under(capsys, home, cli_agent, _grant(company, cli_agent))
    assert code == 0 and "was not checked here" in err


def test_a_policy_that_does_not_load_is_a_note(home, capsys, company, cli_agent):
    broken = home / "home" / "policy.json"
    broken.write_text("{")
    broken.chmod(0o600)
    code, _, err = _sign_under(capsys, home, cli_agent, _grant(company, cli_agent))
    assert code == 0
    assert "Note: the keys your policy pins were not used" in err
    assert "was not checked here" in err


def test_delegate_checks_the_grant_it_passes_on(home, capsys, boss, cli_agent):
    _key_file(home, cli_agent)
    grant = _grant(boss, cli_agent)
    args = ["delegate", "--to", "did:web:helper.example", "--action", "read"]
    args += ["--resource", "files/a", "--parent", "grant.json", "--out", "chain.json"]
    args += ["--key", "agent.jwk", "--did", cli_agent.did]
    (home / "grant.json").write_text(json.dumps(_changed(grant, resource="files/a")))
    code, _, err = _run(capsys, *args)
    assert code == 1 and REFUSED in err and not (home / "chain.json").exists()
    (home / "grant.json").write_text(json.dumps(grant))
    code, _, err = _run(capsys, *args)
    assert code == 0 and err.strip().startswith("It ends ") and "\n" not in err.strip()
    # It cannot outlast the grant above it, so a longer time is no advice.
    assert err.strip().endswith(" UTC, because the grant it is made from ends then")
    assert (home / "chain.json").exists()


# -- the forms a key or a document comes in ----------------------------------


def test_our_own_document_class_and_raw_keys_are_taken(company):
    from vouch.did.web import DIDDocument

    helper = _identity()
    grant = _grant(company, helper)
    ed25519 = multikey.decode(_key(company))[1]
    document = {
        "id": COMPANY,
        "verificationMethod": [
            {
                "id": f"{COMPANY}#key-1",
                "type": "Multikey",
                "controller": COMPANY,
                "publicKeyMultibase": _key(company),
            }
        ],
        "assertionMethod": [f"{COMPANY}#key-1"],
    }
    for known in (
        {"documents": {COMPANY: DIDDocument.from_json(document)}},
        {"documents": {COMPANY: document}},
        {"documents": {COMPANY: json.dumps(document)}},
        {"documents": {COMPANY: json.dumps(document).encode()}},
        {"key_resolver": lambda did: ed25519},
        {"key_resolver": lambda did: {"ed25519": _key(company)}},
        {"key_resolver": lambda did: company.get_public_key_jwk()},
    ):
        assert check_parent_grants(grant, **known) == {"refusal": None, "unchecked": []}
        changed = check_parent_grants(_changed(grant, action="delete"), **known)
        assert changed["refusal"]


def test_a_post_quantum_key_counts_in_every_form(company):
    helper = _identity()
    grant = company.sign_post_quantum(
        {"action": "read", "target": "files", "resource": "reports", "delegatee": helper.did}
    )
    raw = company.public_key_mldsa()
    text = multikey.encode_mldsa_public(raw)
    for key in (raw, text):
        pair = {"ed25519": _key(company), "mldsa": key}
        for form in (pair, SimpleNamespace(**pair)):
            known = {"key_resolver": lambda did, form=form: form}
            assert check_parent_grants(grant, **known) == {"refusal": None, "unchecked": []}
            assert check_parent_grants(_changed(grant, action="delete"), **known)["refusal"]


def test_a_key_source_of_the_wrong_kind_is_named(company):
    grant = _grant(company, _identity())

    async def resolver(did):
        return _key(company)

    for known, says in (
        ({"key_resolver": resolver}, "plain function"),
        ({"key_resolver": lambda did: 7}, "not a int"),
        ({"key_resolver": lambda did: b"short"}, "not a bytes"),
        ({"documents": [{"id": COMPANY}]}, "a dict of DID documents, by DID"),
        ({"documents": {COMPANY: "did.json"}}, "text for did:web:company.example that is not"),
    ):
        with pytest.raises(TypeError, match=says):
            check_parent_grants(grant, **known)
