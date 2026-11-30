"""Grant chain rules at every edge: the verified credential's own binding
fields, fleet chains that carry embedded chains, what the signer checks
before it signs under a grant chain, and how the command line and the MCP
verify tool show a sub-grant.

Adversarial by default: sub-grants spliced in from another root, older nested
sub-grants presented where a root grant belongs, actions that embed another
chain, binding fields of the wrong type, intermediate grants broader than the
grant above them, lying embedded links, and shared objects.
"""

from __future__ import annotations

import asyncio
import base64
import copy
import importlib.util
import json
from datetime import datetime, timezone
from pathlib import Path
from types import MappingProxyType

import pytest

import vouch
from vouch import GrantDigestError, Signer, cli, data_integrity, generate_identity
from vouch import grant_chain, grant_digest, multikey, vc
from vouch.async_verifier import AsyncVerifier
from vouch.fleet import verify_delegated_chain
from vouch.grant_chain import SUB_GRANT_NOTE, check_grant_chain, presented_chain_problem
from vouch.verifier import Verifier, verify_delegation_chain

ROOT = Path(__file__).resolve().parent.parent
CAL = "https://calendar.example.com/team"
MISMATCH = "delegation_parent_mismatch"
MALFORMED = "malformed_delegation"


def _gen():
    spec = importlib.util.spec_from_file_location(
        "gen_delegation_chain_vectors", ROOT / "scripts" / "gen_delegation_chain_vectors.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


GEN = _gen()


def _did_key_signer() -> Signer:
    kp = generate_identity()
    raw = base64.urlsafe_b64decode(json.loads(kp.public_key_jwk)["x"] + "==")
    return Signer(
        private_key=kp.private_key_jwk, did="did:key:" + multikey.encode_ed25519_public(raw)
    )


def _gi(delegatee: str, **extra) -> dict:
    return dict(
        {"action": "read", "target": "calendar", "resource": CAL}, delegatee=delegatee, **extra
    )


def _ci(**extra) -> dict:
    return dict({"action": "read", "target": "calendar", "resource": CAL}, **extra)


def _raw(signer: Signer, intent: dict, *, valid_seconds: int = 3600, **subject) -> dict:
    """A credential signed by hand with the credentialSubject fields given,
    bypassing every check the signer makes (what a careless or hostile
    signer could mint)."""
    cred = vc.build_vouch_credential(
        issuer_did=signer.did, intent=intent, valid_seconds=valid_seconds
    )
    cred["credentialSubject"].update(subject)
    cred["proof"] = data_integrity.build_proof(
        cred,
        signer._raw_priv,
        verification_method=signer.verification_method_id(),
        created=datetime.now(timezone.utc),
    )
    return cred


def _resign(signer: Signer, cred: dict) -> dict:
    """``cred`` with its proof replaced by a fresh one from ``signer``."""
    unsigned = {k: v for k, v in cred.items() if k != "proof"}
    unsigned["proof"] = data_integrity.build_proof(
        unsigned,
        signer._raw_priv,
        verification_method=signer.verification_method_id(),
        created=datetime.now(timezone.utc),
    )
    return unsigned


def _nested(signer: Signer, parent: dict, intent: dict, valid_seconds: int = 1800) -> dict:
    """An older nested sub-grant by ``signer`` that embeds the chain above it.
    It is made after its parent, so its window is shorter to stay inside it."""
    return _raw(
        signer,
        intent,
        valid_seconds=valid_seconds,
        delegationChain=GEN._nested_chain(signer, parent, intent),
    )


@pytest.fixture
def p():
    return {n: _did_key_signer() for n in ("root", "root2", "a", "b", "c", "x")}


@pytest.fixture
def chain(p):
    """root -> a -> b through the signer, and the same delegate under root2."""
    root, root2, a, b = p["root"], p["root2"], p["a"], p["b"]
    g1 = root.sign(intent=_gi(a.did), valid_seconds=3600)
    g2 = a.sign(intent=_gi(b.did), parent_credential=g1, valid_seconds=3600)
    g1b = root2.sign(intent=_gi(a.did), valid_seconds=3600)
    g2b = a.sign(intent=_gi(b.did), parent_credential=g1b, valid_seconds=3600)
    return {"g1": g1, "g2": g2, "g1b": g1b, "g2b": g2b}


def _every_path(cred, holder: Signer, roots):
    """The reason each Python verifier gives (None when it accepts)."""
    key = holder.get_public_key_multikey()
    out = {"verify_delegation_chain": verify_delegation_chain(cred, trusted_roots=roots)}
    outcome = Verifier.verify(cred, public_key=key, trusted_roots=roots, replay_store=False)
    out["Verifier.verify"] = None if outcome.valid else outcome.reason
    # did:key issuers: the key comes from the DID itself.
    checked = Verifier(allow_did_resolution=False).check_vouch_credential(
        cred, trusted_roots=roots, replay_store=False
    )
    out["check_vouch_credential"] = None if checked.valid else checked.reason
    module = vouch.verify(cred, trusted_roots=roots, replay_store=False)
    out["vouch.verify"] = None if module.valid else module.reason
    shape = Verifier.check_structure_only(cred)
    out["check_structure_only"] = None if shape.valid else shape.reason

    async def run():
        return await AsyncVerifier(allow_did_resolution=False).verify(
            cred, public_key=key, trusted_roots=roots
        )

    async_outcome = asyncio.run(run())
    out["AsyncVerifier.verify"] = None if async_outcome.valid else async_outcome.reason
    return out


# ---------------------------------------------------------------------------
# The verified credential's own binding fields
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("digest", ["wrong", None], ids=["wrong_digest", "digest_null"])
def test_a_credential_with_a_chain_and_a_digest_is_malformed_everywhere(p, chain, digest):
    b = p["b"]
    links = GEN._plain_links([chain["g1"], chain["g2"]], _ci())
    value = grant_digest(chain["g1b"]) if digest == "wrong" else None
    cred = _raw(b, _ci(), valid_seconds=600, delegationChain=links, parentGrantDigest=value)
    reasons = _every_path(cred, b, [p["root"].did])
    assert set(reasons.values()) == {MALFORMED}, reasons


@pytest.mark.parametrize(
    "fields",
    [
        {"parentGrantDigest": None},
        {"parentGrantDigest": 5},
        {"parentGrantDigest": ["u"]},
        {"parentGrantDigest": {}},
        {"delegationChain": None},
    ],
    ids=["digest_null", "digest_number", "digest_list", "digest_object", "chain_null"],
)
def test_a_bare_grant_with_a_bad_binding_field_is_malformed_everywhere(p, fields):
    a, b = p["a"], p["b"]
    grant = _raw(a, _gi(b.did), **fields)
    reasons = _every_path(grant, a, [p["root"].did])
    assert set(reasons.values()) == {MALFORMED}, reasons


def test_a_sub_grant_alone_verifies_and_its_passport_names_the_parent(p, chain):
    a, root = p["a"], p["root"]
    g1, g2 = chain["g1"], chain["g2"]
    reasons = _every_path(g2, a, [root.did])
    assert set(reasons.values()) == {None}, reasons
    outcome = Verifier.verify(g2, public_key=a.get_public_key_multikey(), replay_store=False)
    assert outcome.passport.parent_grant_digest == grant_digest(g1)
    # Not a sub-grant: a root grant, and a credential with a chain.
    root_passport = Verifier.verify(
        g1, public_key=root.get_public_key_multikey(), replay_store=False
    ).passport
    assert root_passport.parent_grant_digest is None
    leaf = p["b"].sign(intent=_ci(), parent_credential=grant_chain(g1, g2))
    ok, leaf_passport = vouch.verify(leaf, trusted_roots=[root.did], replay_store=False)
    assert ok and leaf_passport.parent_grant_digest is None


# ---------------------------------------------------------------------------
# Fleet chains with embedded chains
# ---------------------------------------------------------------------------


def _roots(*signers: Signer) -> dict:
    return {s.did: s.get_public_key_multikey() for s in signers}


def _fleet(creds, roots):
    return verify_delegated_chain(
        creds, trusted_roots=roots, allow_did_resolution=False, replay_store=False
    )


def test_fleet_refuses_a_nested_sub_grant_from_another_root(p, chain):
    """a holds grants from two trusted roots. Its older nested sub-grant made
    under root2's grant cannot follow root's grant."""
    root, root2, a, b = p["root"], p["root2"], p["a"], p["b"]
    nested_b = _nested(a, chain["g1b"], _gi(b.did))
    leaf = b.sign(intent=_ci(), valid_seconds=300)
    roots = _roots(root, root2)
    result = _fleet([chain["g1"], nested_b, leaf], roots)
    assert result.reason == "credential 1: delegation_parent_mismatch"
    assert presented_chain_problem([chain["g1"], nested_b, leaf]) == (1, MISMATCH)
    # Presented under the grant it was made under, it is fine.
    assert _fleet([chain["g1b"], nested_b, leaf], roots).ok


def test_fleet_refuses_a_nested_sub_grant_as_credential_0(p, chain):
    root, a, b = p["root"], p["a"], p["b"]
    nested = _nested(a, chain["g1"], _gi(b.did))
    leaf = b.sign(intent=_ci(), valid_seconds=300)
    result = _fleet([nested, leaf], _roots(root, a))
    assert result.reason == "credential 0: delegation_parent_mismatch"
    flat = _fleet([chain["g2"], leaf], _roots(root, a))
    assert flat.reason == "credential 0: delegation_parent_mismatch"


def test_fleet_refuses_an_action_that_embeds_another_chain(p, chain):
    root, root2, b = p["root"], p["root2"], p["b"]
    roots = _roots(root, root2)
    elsewhere = b.sign(
        intent=_ci(), parent_credential=grant_chain(chain["g1b"], chain["g2b"]), valid_seconds=300
    )
    result = _fleet([chain["g1"], chain["g2"], elsewhere], roots)
    assert result.reason == "credential 2: delegation_parent_mismatch"
    here = b.sign(
        intent=_ci(), parent_credential=grant_chain(chain["g1"], chain["g2"]), valid_seconds=300
    )
    assert _fleet([chain["g1"], chain["g2"], here], roots).ok


@pytest.mark.parametrize(
    "fields",
    [
        {"parentGrantDigest": "digest-of-g1", "delegationChain": "nested-under-g1"},
        {"delegationChain": None},
        {"delegationChain": {}},
        {"parentGrantDigest": None},
    ],
    ids=["digest_and_chain", "chain_null", "chain_object", "digest_null"],
)
def test_fleet_refuses_binding_fields_of_the_wrong_shape(p, chain, fields):
    root, a, b = p["root"], p["a"], p["b"]
    g1 = chain["g1"]
    fields = dict(fields)
    if fields.get("parentGrantDigest") == "digest-of-g1":
        fields["parentGrantDigest"] = grant_digest(g1)
    if fields.get("delegationChain") == "nested-under-g1":
        fields["delegationChain"] = GEN._nested_chain(a, g1, _gi(b.did))
    sub = _raw(a, _gi(b.did), **fields)
    leaf = b.sign(intent=_ci(), valid_seconds=300)
    result = _fleet([g1, sub, leaf], _roots(root))
    assert result.reason == "credential 1: malformed_delegation"


def test_fleet_accepts_older_nested_chains_and_mixed_chains(p, chain):
    root, a, b, c = p["root"], p["a"], p["b"], p["c"]
    g1 = chain["g1"]
    g2n = _nested(a, g1, _gi(b.did))
    g3n = _nested(b, g2n, _gi(c.did), valid_seconds=900)
    leaf = c.sign(intent=_ci(), valid_seconds=300)
    roots = _roots(root)
    assert _fleet([g1, g2n, g3n, leaf], roots).ok
    # A nested action at the end, then a flat sub-grant after a nested one.
    nested_leaf = _raw(
        c, _ci(), valid_seconds=300, delegationChain=GEN._nested_chain(c, g3n, _ci())
    )
    assert _fleet([g1, g2n, g3n, nested_leaf], roots).ok
    g3 = b.sign(intent=_gi(c.did), parent_credential=g2n, valid_seconds=900)
    assert _fleet([g1, g2n, g3, leaf], roots).ok
    # The same nested sub-grant one place later does not follow on.
    assert _fleet([g1, g2n, g2n, g3n, leaf], roots).reason == (
        "credential 2: delegation_parent_mismatch"
    )


def test_the_last_embedded_link_must_carry_the_previous_credential(p, chain):
    a, b = p["a"], p["b"]
    g1 = chain["g1"]
    links = GEN._nested_chain(a, g1, _gi(b.did))
    no_grant = copy.deepcopy(links)
    del no_grant[-1]["parentCredential"]
    not_an_object = copy.deepcopy(links)
    not_an_object[-1]["parentCredential"] = json.dumps(g1)
    not_a_link = copy.deepcopy(links)
    not_a_link[-1] = "link"
    for embedded in (no_grant, not_an_object, not_a_link):
        sub = {"issuer": a.did, "credentialSubject": {"delegationChain": embedded}}
        assert presented_chain_problem([g1, sub]) == (1, MISMATCH)
    # A grant with no JCS form is malformed, wherever it sits.
    bad = copy.deepcopy(links)
    bad[-1]["parentCredential"]["credentialSubject"]["intent"]["x"] = float("nan")
    sub = {"issuer": a.did, "credentialSubject": {"delegationChain": bad}}
    assert presented_chain_problem([g1, sub]) == (1, MALFORMED)
    nan_root = copy.deepcopy(g1)
    nan_root["x"] = float("nan")
    sub = {"credentialSubject": {"parentGrantDigest": grant_digest(g1)}}
    assert presented_chain_problem([nan_root, sub]) == (1, MALFORMED)


@pytest.mark.parametrize(
    "position, value",
    [(0, "json"), (1, None), (1, "proxy"), (2, 7)],
    ids=["json_string", "none", "mapping_proxy", "number"],
)
def test_fleet_refuses_a_credential_that_is_not_a_json_object(p, chain, position, value):
    b = p["b"]
    creds = [chain["g1"], chain["g2"], b.sign(intent=_ci(), valid_seconds=300)]
    if value == "json":
        value = json.dumps(creds[position])
    elif value == "proxy":
        value = MappingProxyType(creds[position])
    creds[position] = value
    result = _fleet(creds, _roots(p["root"]))
    assert result.reason == f"credential {position} is not a JSON object"
    assert presented_chain_problem(creds) == (position, MALFORMED)


def test_fleet_takes_any_iterable(p, chain):
    b = p["b"]
    creds = [chain["g1"], chain["g2"], b.sign(intent=_ci(), valid_seconds=300)]
    lines = [json.dumps(c) for c in creds]
    roots = _roots(p["root"])
    assert _fleet(map(json.loads, lines), roots).ok
    assert _fleet((c for c in creds), roots).ok
    assert _fleet(tuple(creds), roots).ok
    assert _fleet(iter([]), roots).reason == "empty chain"


def test_a_fleet_binding_refusal_looks_up_no_key(p, chain, monkeypatch):
    import vouch.fleet as fleet

    def no_lookup(*_a, **_k):
        raise AssertionError("a credential was verified or a key looked up")

    monkeypatch.setattr(fleet, "verify", no_lookup)
    monkeypatch.setattr(Verifier, "_resolve_credential_public_key", no_lookup)
    a, b = p["a"], p["b"]
    nested_b = _nested(a, chain["g1b"], _gi(b.did))
    result = _fleet([chain["g1"], nested_b, b.sign(intent=_ci())], _roots(p["root"]))
    assert result.reason == "credential 1: delegation_parent_mismatch"


# ---------------------------------------------------------------------------
# What the signer checks before it signs under a grant chain
# ---------------------------------------------------------------------------


BROADER = "Delegation refused: a grant in the grant chain is broader than the grant before it on "


def test_the_signer_refuses_an_intermediate_grant_broader_than_the_root(p, chain):
    a, b = p["a"], p["b"]
    g1 = chain["g1"]
    broad = _raw(a, _gi(b.did, action=["read", "write"]), parentGrantDigest=grant_digest(g1))
    with pytest.raises(ValueError) as e:
        b.sign(intent=_ci(action="write"), parent_credential=[g1, broad], valid_seconds=60)
    assert str(e.value) == BROADER + "'action'"
    # The intent the signer was asked for is inside the broad grant but not
    # inside the root: still refused, for the same reason.
    with pytest.raises(ValueError, match="broader than the grant before it on 'action'"):
        b.sign(intent=_ci(), parent_credential=[g1, broad], valid_seconds=60)
    with pytest.raises(ValueError, match="broader than the grant before it on 'action'"):
        grant_chain([g1], broad)


def test_the_signer_refuses_an_intermediate_grant_that_outlives_the_root(p):
    root, a, b, c = p["root"], p["a"], p["b"], p["c"]
    short = root.sign(intent=_gi(a.did), valid_seconds=120)
    long = _raw(a, _gi(b.did), parentGrantDigest=grant_digest(short), valid_seconds=7200)
    for intent in (_ci(), _gi(c.did)):
        with pytest.raises(ValueError) as e:
            b.sign(intent=intent, parent_credential=[short, long], valid_seconds=3600)
        assert str(e.value) == BROADER + "'time'"
    with pytest.raises(ValueError, match="on 'time'"):
        grant_chain(short, long)


def test_a_chain_built_by_the_signer_passes_its_own_check(p, chain):
    """Honest chains clamp every window to the grant above, so they nest."""
    b, c = p["b"], p["c"]
    g3 = b.sign(intent=_gi(c.did), parent_credential=grant_chain(chain["g1"], chain["g2"]))
    handoff = grant_chain(grant_chain(chain["g1"], chain["g2"]), g3)
    leaf = c.sign(intent=_ci(), parent_credential=handoff, valid_seconds=86400)
    assert verify_delegation_chain(leaf, trusted_roots=[p["root"].did]) is None


@pytest.mark.parametrize(
    "field, message",
    [
        (
            "subject",
            "Delegation refused: grant 2 of the grant chain embeds a link whose subject is "
            "not the delegatee of grant 1",
        ),
        (
            "issuer",
            "Delegation refused: grant 2 of the grant chain embeds a link whose issuer is "
            "not the issuer of grant 1",
        ),
    ],
)
def test_the_signer_refuses_a_nested_grant_whose_embedded_link_lies(p, chain, field, message):
    a, b, x = p["a"], p["b"], p["x"]
    links = GEN._nested_chain(a, chain["g1"], _gi(b.did))
    links[0][field] = x.did
    lying = _raw(a, _gi(b.did), delegationChain=links)
    with pytest.raises(ValueError) as e:
        b.sign(intent=_ci(), parent_credential=lying, valid_seconds=60)
    assert str(e.value) == message
    with pytest.raises(ValueError) as e:
        check_grant_chain([chain["g1"], lying], _ci())
    assert str(e.value) == message


def test_links_share_nothing_with_the_callers_grants(p, chain):
    b = p["b"]
    handed = grant_chain(chain["g1"], chain["g2"])
    before = copy.deepcopy(handed)
    cred = b.sign(intent=_ci(), parent_credential=handed, valid_seconds=60)
    links = cred["credentialSubject"]["delegationChain"]
    assert links[0]["parentCredential"] == handed[0]
    assert links[0]["parentCredential"] is not handed[0]
    assert links[0]["intent"] is not handed[1]["credentialSubject"]["intent"]
    links[0]["intent"]["action"] = "write"
    links[1]["parentCredential"]["credentialSubject"]["intent"]["action"] = "write"
    assert handed == before
    # Links copied from an older nested grant are copies too.
    a = p["a"]
    nested = _nested(a, chain["g1"], _gi(b.did))
    out = b.sign(intent=_ci(), parent_credential=nested, valid_seconds=60)
    copied = out["credentialSubject"]["delegationChain"][0]
    embedded = nested["credentialSubject"]["delegationChain"][0]
    assert copied == embedded and copied is not embedded
    assert copied["parentCredential"] is not embedded["parentCredential"]


def test_an_issuer_object_is_carried_as_its_id(p):
    root, a = p["root"], p["a"]
    grant = vc.build_vouch_credential(issuer_did=root.did, intent=_gi(a.did), valid_seconds=3600)
    grant["issuer"] = {"id": root.did, "name": "Root"}
    grant = _resign(root, grant)
    cred = a.sign(intent=_ci(), parent_credential=grant, valid_seconds=60)
    assert cred["credentialSubject"]["delegationChain"][0]["issuer"] == root.did
    assert verify_delegation_chain(cred, trusted_roots=[root.did]) is None


@pytest.mark.parametrize("issuer", [42, {"id": 5}, {"name": "Root"}, ["did:key:z"]])
def test_the_signer_refuses_an_issuer_that_is_not_a_did_string(p, issuer):
    root, a = p["root"], p["a"]
    grant = root.sign(intent=_gi(a.did), valid_seconds=3600)
    grant["issuer"] = issuer
    with pytest.raises(ValueError) as e:
        a.sign(intent=_ci(), parent_credential=_resign(root, grant), valid_seconds=60)
    assert str(e.value) == (
        "Delegation refused: grant 1 of the grant chain has an issuer that is not a string "
        "or an object with a string id"
    )


@pytest.mark.parametrize(
    "value, kind",
    [
        (float("nan"), "ValueError"),
        ({"secret-value"}, "TypeError"),
        ("\udc80", "UnicodeEncodeError"),
    ],
    ids=["nan", "set", "lone_surrogate"],
)
def test_a_digest_error_names_the_kind_of_error_only(value, kind):
    with pytest.raises(GrantDigestError) as e:
        grant_digest({"x": value})
    assert str(e.value) == f"not plain JSON ({kind})"


# ---------------------------------------------------------------------------
# The command line
# ---------------------------------------------------------------------------


@pytest.fixture
def _home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    for name in ("VOUCH_TRUSTED_ROOTS", "VOUCH_PUBLIC_KEY", "VOUCH_PRIVATE_KEY", "VOUCH_DID"):
        monkeypatch.delenv(name, raising=False)
    return tmp_path


def _who(signer: Signer):
    return ["--key", signer._key.export_private(), "--did", signer.did]


def test_cli_sign_with_a_delegatee_under_a_parent_prints_the_grant_chain(p, chain, _home, capsys):
    root, b, c = p["root"], p["b"], p["c"]
    handed = _home / "chain.json"
    handed.write_text(json.dumps(grant_chain(chain["g1"], chain["g2"])))
    capsys.readouterr()
    intent = json.dumps(_gi(c.did))
    assert cli.main(["sign", intent, "--json", "--parent", str(handed), *_who(b)]) == 0
    out = json.loads(capsys.readouterr().out)
    assert isinstance(out, list) and len(out) == 3
    assert out[:2] == [chain["g1"], chain["g2"]]
    assert out[2]["credentialSubject"]["parentGrantDigest"] == grant_digest(chain["g2"])
    # c signs under what was printed, and the result verifies.
    longer = _home / "chain-c.json"
    longer.write_text(json.dumps(out))
    assert cli.main(["sign", json.dumps(_ci()), "--json", "--parent", str(longer), *_who(c)]) == 0
    cred = json.loads(capsys.readouterr().out)
    assert verify_delegation_chain(cred, trusted_roots=[root.did]) is None
    # Without a delegatee the output is the credential, as before.
    assert cli.main(["sign", json.dumps(_ci()), "--json", "--parent", str(handed), *_who(b)]) == 0
    assert isinstance(json.loads(capsys.readouterr().out), dict)


def test_cli_verify_notes_a_sub_grant(p, chain, _home, capsys):
    sub = _home / "sub.json"
    sub.write_text(json.dumps(chain["g2"]))
    capsys.readouterr()
    assert cli.main(["verify", str(sub)]) == 0
    out = capsys.readouterr().out
    assert "VALID" in out
    assert f"   {SUB_GRANT_NOTE}\n" in out
    assert SUB_GRANT_NOTE == "This is a sub-grant: verify it with its grant chain."
    assert cli.main(["verify", str(sub), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["parent_grant_digest"] == grant_digest(chain["g1"])
    root_grant = _home / "root.json"
    root_grant.write_text(json.dumps(chain["g1"]))
    assert cli.main(["verify", str(root_grant)]) == 0
    assert SUB_GRANT_NOTE not in capsys.readouterr().out


def test_cli_verify_on_a_list_says_what_to_pass(p, chain, _home, capsys):
    path = _home / "chain.json"
    path.write_text(json.dumps(grant_chain(chain["g1"], chain["g2"])))
    capsys.readouterr()
    assert cli.main(["verify", str(path), "--trust", p["root"].did]) == 1
    out = capsys.readouterr().out
    assert "the credential is not a JSON object" in out
    assert (
        "This is a JSON list, such as a grant chain. Pass one grant or one credential "
        "instead: a grant chain is checked when you run `vouch verify` on a credential "
        "signed under it."
    ) in out


# ---------------------------------------------------------------------------
# The MCP verify tool
# ---------------------------------------------------------------------------


def test_mcp_verify_notes_a_sub_grant(chain):
    from vouch.integrations.mcp import server

    out = server.verify(json.dumps(chain["g2"]))
    assert out.startswith("VERIFIED")
    assert out.endswith(f"\n  {SUB_GRANT_NOTE}")
    assert SUB_GRANT_NOTE not in server.verify(json.dumps(chain["g1"]))
