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
import os
from datetime import datetime, timezone
from pathlib import Path
from types import MappingProxyType

import pytest

import vouch
from vouch.delegation.grants import GrantDigestError
from vouch import Signer, cli, generate_identity
from vouch.crypto import data_integrity
from vouch import grant_chain, grant_digest, credential as vc
from vouch.crypto import multikey
from vouch.identity.fleet import verify_delegated_chain
from vouch.delegation.grants import SUB_GRANT_NOTE, check_grant_chain, presented_chain_problem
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
    out = {"verify_delegation_chain": verify_delegation_chain(cred, trusted_root=roots)}
    outcome = Verifier.verify(cred, public_key=key, trusted_root=roots, replay_store=False)
    out["Verifier.verify"] = None if outcome.valid else outcome.reason
    # did:key issuers: the key comes from the DID itself.
    checked = Verifier(allow_did_resolution=False).check_vouch_credential(
        cred, trusted_root=roots, replay_store=False
    )
    out["check_vouch_credential"] = None if checked.valid else checked.reason
    module = vouch.verify(cred, trusted_root=roots, replay_store=False)
    out["vouch.verify"] = None if module.valid else module.reason
    shape = Verifier.check_structure_only(cred)
    out["check_structure_only"] = None if shape.valid else shape.reason

    async def run():
        return await Verifier.averify(
            cred,
            public_key=key,
            trusted_root=roots,
            allow_did_resolution=False,
            replay_store=False,
        )

    async_outcome = asyncio.run(run())
    out["Verifier.averify"] = None if async_outcome.valid else async_outcome.reason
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
    # With roots named, a digest is not a chain: from a non-root the full
    # verifiers refuse it like any credential without one (the grant chain is
    # checked apart). The chain check and the shape check pass it.
    reasons = _every_path(g2, a, [root.did])
    assert reasons["check_structure_only"] is None, reasons
    assert {r for k, r in reasons.items() if k != "check_structure_only"} <= {
        None,
        "delegation_chain_required",
    }, reasons
    assert reasons["Verifier.verify"] == "delegation_chain_required", reasons
    outcome = Verifier.verify(g2, public_key=a.get_public_key_multikey(), replay_store=False)
    assert outcome.passport.parent_grant_digest == grant_digest(g1)
    # Not a sub-grant: a root grant, and a credential with a chain.
    root_passport = Verifier.verify(
        g1, public_key=root.get_public_key_multikey(), replay_store=False
    ).passport
    assert root_passport.parent_grant_digest is None
    leaf = p["b"].sign(intent=_ci(), parent_credential=grant_chain(g1, g2))
    ok, leaf_passport = vouch.verify(leaf, trusted_root=[root.did], replay_store=False)
    assert ok and leaf_passport.parent_grant_digest is None


# ---------------------------------------------------------------------------
# Fleet chains with embedded chains
# ---------------------------------------------------------------------------


def _roots(*signers: Signer) -> dict:
    return {s.did: s.get_public_key_multikey() for s in signers}


def _fleet(creds, roots):
    return verify_delegated_chain(
        creds, trusted_root=roots, allow_did_resolution=False, replay_store=False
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
    # Signed after g3, so its window starts inside g3's.
    leaf_under_g3 = c.sign(intent=_ci(), valid_seconds=300)
    assert _fleet([g1, g2n, g3, leaf_under_g3], roots).ok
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
    import vouch.identity.fleet as fleet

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
    assert verify_delegation_chain(leaf, trusted_root=[p["root"].did]) is None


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
    assert verify_delegation_chain(cred, trusted_root=[root.did]) is None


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
    # --key names where the key is (a key file), never the key itself.
    import tempfile

    fd, path = tempfile.mkstemp(suffix=".jwk")
    with os.fdopen(fd, "w") as handle:
        handle.write(signer._key.export_private())
    return ["--key", path, "--did", signer.did]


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
    assert verify_delegation_chain(cred, trusted_root=[root.did]) is None
    # Without a delegatee the output is the credential, as before.
    assert cli.main(["sign", json.dumps(_ci()), "--json", "--parent", str(handed), *_who(b)]) == 0
    assert isinstance(json.loads(capsys.readouterr().out), dict)


def test_cli_verify_notes_a_sub_grant(p, chain, _home, capsys):
    sub = _home / "sub.json"
    sub.write_text(json.dumps(chain["g2"]))
    capsys.readouterr()
    assert cli.main(["verify", "--trust", chain["g2"]["issuer"], str(sub)]) == 0
    out = capsys.readouterr().out
    assert "VALID" in out
    assert f"   {SUB_GRANT_NOTE}\n" in out
    assert SUB_GRANT_NOTE == "This is a sub-grant: verify it with its grant chain."
    assert cli.main(["verify", "--trust", chain["g2"]["issuer"], str(sub), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["parent_grant_digest"] == grant_digest(chain["g1"])
    root_grant = _home / "root.json"
    root_grant.write_text(json.dumps(chain["g1"]))
    assert cli.main(["verify", "--trust", chain["g1"]["issuer"], str(root_grant)]) == 0
    assert SUB_GRANT_NOTE not in capsys.readouterr().out


def _verify_list(value, _home, capsys, *options):
    path = _home / "chain.json"
    path.write_text(json.dumps(value))
    capsys.readouterr()
    code = cli.main(["verify", str(path), *options])
    return code, capsys.readouterr().out


def test_cli_verify_checks_a_grant_chain(p, chain, _home, capsys):
    grants = grant_chain(chain["g1"], chain["g2"])
    holder = chain["g2"]["credentialSubject"]["intent"]["delegatee"]
    code, out = _verify_list(grants, _home, capsys, "--trust", p["root"].did)
    assert code == 0
    assert f"Chain:   2 grants, starting at {p['root'].did}" in out
    assert f"It lets {holder} act" in out
    code, out = _verify_list(grants, _home, capsys, "--trust", p["root"].did, "--json")
    answer = json.loads(out)
    assert code == 0 and answer["valid"] is True
    assert answer["grant_to"] == holder and answer["delegation_root"] == p["root"].did


def test_cli_verify_refuses_a_bad_grant_chain(p, chain, _home, capsys):
    trust = ("--trust", p["root"].did)
    g1, g2 = chain["g1"], chain["g2"]
    code, out = _verify_list([g1, g2], _home, capsys)
    assert code == 1 and f"run `vouch trust {p['root'].did}`" in out
    wide = copy.deepcopy(g2)
    wide["credentialSubject"]["intent"]["action"] = "delete"
    code, out = _verify_list([g1, wide], _home, capsys, *trust)
    assert code == 1 and "the signature does not verify" in out and g2["issuer"] in out
    wider_root = copy.deepcopy(g1)
    wider_root["credentialSubject"]["intent"]["resource"] = "everything"
    code, out = _verify_list([wider_root], _home, capsys, *trust)
    assert code == 1 and "the signature does not verify" in out
    code, out = _verify_list([wider_root, g2], _home, capsys, *trust)
    assert code == 1 and "a grant was changed" in out
    for cut in ([g2], [g2, g1], [], [g1, "x"], [None]):
        code, out = _verify_list(cut, _home, capsys, *trust, "--json")
        assert code == 1 and json.loads(out)["valid"] is False


def test_cli_verify_on_a_sub_grant_alone_asks_for_its_chain(p, chain, _home, capsys):
    path = _home / "sub.json"
    path.write_text(json.dumps(chain["g2"]))
    capsys.readouterr()
    assert cli.main(["verify", str(path)]) == 1
    out = capsys.readouterr().out
    assert "this is a sub-grant, and the grants above it are not in this file" in out
    assert "Check the whole grant chain" in out
    # Trusting the agent that made the sub-grant is never the advice.
    assert "vouch trust" not in out and "--trust" not in out
    assert cli.main(["verify", str(path), "--trust", p["root"].did, "--json"]) == 1
    assert "sub-grant" in json.loads(capsys.readouterr().out)["reason"]


# ---------------------------------------------------------------------------
# The MCP verify tool
# ---------------------------------------------------------------------------


def test_mcp_verify_notes_a_sub_grant(chain, monkeypatch):
    pytest.importorskip("mcp", reason="MCP SDK not installed")
    from vouch.servers import mcp_signer as server

    # verify answers only for issuers this server trusts; trusted_issuers
    # narrows the check to one of them.
    issuers = f"{chain['g2']['issuer']},{chain['g1']['issuer']}"
    server._amend_policy(trust={"issuers": issuers})
    out = server.verify(json.dumps(chain["g2"]), trusted_issuers=chain["g2"]["issuer"])
    assert out.startswith("VERIFIED")
    assert out.endswith(f"\n  {SUB_GRANT_NOTE}")
    g1 = json.dumps(chain["g1"])
    assert SUB_GRANT_NOTE not in server.verify(g1, trusted_issuers=chain["g1"]["issuer"])


# ---------------------------------------------------------------------------
# Fleet chains: how the issuer is read, and what is refused first
# ---------------------------------------------------------------------------


def _with_issuer(signer: Signer, cred: dict, issuer) -> dict:
    """``cred`` with its issuer replaced and its proof made again by ``signer``."""
    cred = copy.deepcopy(cred)
    cred["issuer"] = issuer
    return _resign(signer, cred)


def test_fleet_reads_an_issuer_object_as_its_id(p, chain):
    root, a, b = p["root"], p["a"], p["b"]
    roots = _roots(root)
    # The root grant's issuer is an object.
    g1 = _with_issuer(root, chain["g1"], {"id": root.did, "name": "Root"})
    g2 = a.sign(intent=_gi(b.did), parent_credential=g1, valid_seconds=3000)
    leaf = b.sign(intent=_ci(), parent_credential=grant_chain(g1, g2), valid_seconds=60)
    result = _fleet([g1, g2, leaf], roots)
    assert result.ok, result.reason
    assert result.root_did == root.did
    # An intermediate grant and a leaf with an issuer object.
    mid = _raw(a, _gi(b.did), parentGrantDigest=grant_digest(chain["g1"]), valid_seconds=3000)
    mid = _with_issuer(a, mid, {"id": a.did})
    leaf = b.sign(intent=_ci(), parent_credential=[chain["g1"], mid], valid_seconds=60)
    assert _fleet([chain["g1"], mid, leaf], roots).ok
    plain_leaf = _with_issuer(b, b.sign(intent=_ci(), valid_seconds=60), {"id": b.did})
    assert _fleet([chain["g1"], chain["g2"], plain_leaf], roots).ok


@pytest.mark.parametrize(
    "issuer",
    [{"name": "B"}, {"id": 5}, {"id": ""}, "", 7, None, [], [{"id": "did:key:z"}], [5]],
    ids=[
        "object_without_id",
        "object_with_number_id",
        "object_with_empty_id",
        "empty_string",
        "number",
        "null",
        "empty_list",
        "list_of_objects",
        "list_of_numbers",
    ],
)
def test_fleet_reads_any_other_issuer_shape_as_no_issuer(p, chain, issuer):
    b = p["b"]
    leaf = b.sign(intent=_ci(), valid_seconds=60)
    leaf["issuer"] = issuer
    result = _fleet([chain["g1"], chain["g2"], leaf], _roots(p["root"]))
    assert result.reason == "credential 2 has no issuer"


def test_fleet_reads_the_first_entry_of_an_issuer_list(p, chain):
    root = p["root"]
    g1 = _with_issuer(root, chain["g1"], [root.did, "did:web:other.example"])
    result = _fleet([g1], _roots(root))
    # The list's first entry is the issuer, so it is looked up as the root
    # (the verifier itself reads no issuer list, so the proof check fails).
    assert result.reason == "credential 0 failed verification"
    other = _with_issuer(root, chain["g1"], ["did:web:other.example", root.did])
    assert _fleet([other], _roots(root)).reason == (
        "root issuer 'did:web:other.example' is not in trusted_root"
    )


def test_fleet_refuses_a_non_object_anywhere_before_any_other_rule(p, chain):
    root, a, b = p["root"], p["a"], p["b"]
    cut = _raw(root, _gi(a.did), parentGrantDigest=grant_digest(chain["g2"]))
    assert _fleet([cut, "x"], _roots(root)).reason == "credential 1 is not a JSON object"
    null_digest = _raw(a, _gi(b.did), parentGrantDigest=None)
    assert _fleet([chain["g1"], null_digest, 7], _roots(root)).reason == (
        "credential 2 is not a JSON object"
    )


@pytest.mark.parametrize("value", [5, 2.5, True], ids=["int", "float", "bool"])
def test_fleet_refuses_a_chain_that_is_not_iterable(value):
    result = verify_delegated_chain(value, trusted_root={}, allow_did_resolution=False)
    assert not result.ok
    assert result.reason == "the chain is not a list of credentials"


def test_the_binding_rule_takes_any_iterable(p, chain):
    a, b = p["a"], p["b"]
    leaf = b.sign(intent=_ci(), parent_credential=grant_chain(chain["g1"], chain["g2"]))
    creds = [chain["g1"], chain["g2"], leaf]
    assert presented_chain_problem(c for c in creds) is None
    assert presented_chain_problem(iter(creds)) is None
    assert presented_chain_problem(tuple(creds)) is None
    nested_b = _nested(a, chain["g1b"], _gi(b.did))
    assert presented_chain_problem(c for c in [chain["g1"], nested_b, leaf]) == (1, MISMATCH)
    assert presented_chain_problem(c for c in [chain["g1"], "x"]) == (1, MALFORMED)


# ---------------------------------------------------------------------------
# The grant chain helpers: grants that are not objects, malformed roots,
# copies, and parents with no JCS form
# ---------------------------------------------------------------------------


NO_INTENT = "Delegation refused: the parent grant carries no intent object"


@pytest.mark.parametrize(
    "bad", ["x", None, 5, ["nested"], b"bytes"], ids=["str", "none", "int", "list", "bytes"]
)
def test_the_helpers_refuse_a_grant_that_is_not_an_object(p, chain, bad):
    from vouch.delegation.grants import chain_links

    g1 = chain["g1"]
    for grants in ([bad], [g1, bad], [bad, g1]):
        with pytest.raises(ValueError) as e:
            check_grant_chain(grants, _ci())
        assert str(e.value) == NO_INTENT
        with pytest.raises(ValueError) as e:
            chain_links(grants, _ci())
        assert str(e.value) == NO_INTENT


def test_the_helpers_refuse_a_grant_whose_subject_carries_no_intent(p, chain):
    from vouch.delegation.grants import chain_links

    no_intent = copy.deepcopy(chain["g2"])
    del no_intent["credentialSubject"]["intent"]
    no_subject = copy.deepcopy(chain["g2"])
    no_subject["credentialSubject"] = "subject"
    for bad in (no_intent, no_subject):
        for fn in (check_grant_chain, chain_links):
            with pytest.raises(ValueError) as e:
                fn([chain["g1"], bad], _ci())
            assert str(e.value) == NO_INTENT


def _with_window(signer: Signer, cred: dict, **window) -> dict:
    cred = copy.deepcopy(cred)
    cred.update(window)
    return _resign(signer, cred)


@pytest.mark.parametrize(
    "dimension", ["rate", "policy", "action", "resource", "time"], ids=lambda d: d
)
def test_a_malformed_first_grant_is_named_as_malformed(p, dimension):
    root, a, b, c = p["root"], p["a"], p["b"], p["c"]
    if dimension == "rate":
        g1 = _raw(root, _gi(a.did, rate="lots"))
    elif dimension == "policy":
        g1 = _raw(root, _gi(a.did, policy=["not", "an", "object"]))
    elif dimension == "action":
        # The signer refuses action 7, so it is written in after signing.
        g1 = root.sign(intent=_gi(a.did))
        g1["credentialSubject"]["intent"]["action"] = 7
        g1 = _resign(root, g1)
    elif dimension == "resource":
        g1 = root.sign(intent=_gi(a.did))
        g1["credentialSubject"]["intent"]["resource"] = 7
        g1 = _resign(root, g1)
    else:
        g1 = _with_window(root, root.sign(intent=_gi(a.did)), validUntil="soon")
    g2 = _raw(a, _gi(b.did), parentGrantDigest=grant_digest(g1), valid_seconds=600)
    message = f"Delegation refused: grant 1 of the grant chain has a malformed '{dimension}'"
    with pytest.raises(ValueError) as e:
        check_grant_chain([g1, g2], _ci())
    assert str(e.value) == message
    for intent in (_ci(), _gi(c.did)):
        with pytest.raises(ValueError) as e:
            b.sign(intent=intent, parent_credential=[g1, g2], valid_seconds=60)
        assert str(e.value) == message


def test_a_malformed_later_grant_is_still_broader(p, chain):
    a, b = p["a"], p["b"]
    g2 = _raw(a, _gi(b.did, rate="lots"), parentGrantDigest=grant_digest(chain["g1"]))
    with pytest.raises(ValueError) as e:
        check_grant_chain([chain["g1"], g2], _ci())
    assert str(e.value) == BROADER + "'rate'"


def test_grant_chain_returns_copies(p, chain):
    b, c = p["b"], p["c"]
    g1, g2 = chain["g1"], chain["g2"]
    before = copy.deepcopy([g1, g2])
    handoff = grant_chain(g1, g2)
    assert handoff == [g1, g2]
    assert handoff[0] is not g1 and handoff[1] is not g2
    assert handoff[1]["credentialSubject"] is not g2["credentialSubject"]
    handoff[0]["credentialSubject"]["intent"]["action"] = "write"
    handoff[1]["proof"]["proofValue"] = "z"
    assert [g1, g2] == before
    # A chain passed in is copied too, and so is an older nested grant.
    handed = grant_chain(g1, g2)
    sub = b.sign(intent=_gi(c.did), parent_credential=handed, valid_seconds=600)
    longer = grant_chain(handed, sub)
    assert longer[:2] == handed and longer[0] is not handed[0] and longer[2] is not sub
    nested = _nested(p["a"], g1, _gi(b.did))
    out = grant_chain(nested, b.sign(intent=_gi(c.did), parent_credential=nested))
    embedded = nested["credentialSubject"]["delegationChain"][0]["parentCredential"]
    assert out[0] == embedded and out[0] is not embedded and out[1] is not nested


def _nan_grant(signer: Signer, intent: dict, *, valid_seconds: int = 3600, **subject) -> dict:
    """A signed grant that then had a NaN written into it: it has no JCS
    form, so no digest (a signer handed it as JSON text could get one)."""
    grant = _raw(signer, intent, valid_seconds=valid_seconds, **subject)
    grant["credentialSubject"]["intent"]["note"] = float("nan")
    return grant


PLAIN_JSON = "Delegation refused: the parent grant is not plain JSON, so it has no digest"


def test_a_sub_grant_under_a_parent_with_no_jcs_form_is_refused(p, chain):
    from vouch.delegation.grants import PARENT_NOT_PLAIN_JSON

    assert PARENT_NOT_PLAIN_JSON == PLAIN_JSON
    root, a, b, c = p["root"], p["a"], p["b"], p["c"]
    bad_root = _nan_grant(root, _gi(a.did))
    with pytest.raises(ValueError) as e:
        a.sign(intent=_gi(b.did), parent_credential=bad_root, valid_seconds=60)
    assert str(e.value) == PLAIN_JSON
    assert not isinstance(e.value, GrantDigestError)
    # The direct parent of a grant chain.
    # Made after g1, so its window is shorter to stay inside g1's.
    bad_mid = _nan_grant(
        a, _gi(b.did), valid_seconds=1800, parentGrantDigest=grant_digest(chain["g1"])
    )
    with pytest.raises(ValueError) as e:
        b.sign(intent=_gi(c.did), parent_credential=[chain["g1"], bad_mid], valid_seconds=60)
    assert str(e.value) == PLAIN_JSON


def test_a_post_quantum_sub_grant_under_a_parent_with_no_jcs_form_is_refused(p):
    root, b = p["root"], p["b"]
    # The delegate holds its own ML-DSA key, so only the parent is wrong.
    a = Signer.from_keypair(generate_identity(post_quantum=True))
    with pytest.raises(ValueError) as e:
        a.sign_post_quantum(intent=_gi(b.did), parent_credential=_nan_grant(root, _gi(a.did)))
    assert str(e.value) == PLAIN_JSON


# ---------------------------------------------------------------------------
# What a credential and the trifecta linter read from a delegation link
# ---------------------------------------------------------------------------


def _lying_links(links: list, p) -> list:
    """The same links with every field a link carries next to its grant
    changed: they are covered only by the outer credential's signature."""
    lying = copy.deepcopy(links)
    for link in lying:
        link["issuer"] = p["x"].did
        link["subject"] = p["x"].did
        link["intent"] = {"action": "send_email", "target": "smtp", "resource": "mailto:x"}
        link["validFrom"] = "2000-01-01T00:00:00Z"
        link["validUntil"] = "2999-01-01T00:00:00Z"
        link["parentProofValue"] = "z" * 64
        link["scope"] = ["http_post", "shell"]
    return lying


def test_credential_delegation_chain_reads_each_grant(p, chain, _home):
    from vouch.credential import Credential

    root, b = p["root"], p["b"]
    g1, g2 = chain["g1"], chain["g2"]
    leaf = b.sign(intent=_ci(), parent_credential=grant_chain(g1, g2), valid_seconds=60)
    ok, passport = vouch.verify(leaf, trusted_root=[root.did], replay_store=False)
    assert ok
    read = Credential(leaf).delegation_chain
    assert read == passport.delegation_chain
    assert [link.issuer for link in read] == [root.did, p["a"].did]
    assert [link.subject for link in read] == [p["a"].did, b.did]
    assert read[0].intent == g1["credentialSubject"]["intent"]
    assert (read[1].valid_from, read[1].valid_until) == (g2["validFrom"], g2["validUntil"])
    # Lying link fields change nothing that is read.
    lying = copy.deepcopy(leaf)
    links = lying["credentialSubject"]["delegationChain"]
    lying["credentialSubject"]["delegationChain"] = _lying_links(links, p)
    assert Credential(lying).delegation_chain == read


def test_credential_delegation_chain_reads_a_link_without_a_grant_as_empty(p, chain):
    from vouch.credential import Credential
    from vouch.verifier import CredentialDelegationLink

    leaf = p["b"].sign(intent=_ci(), parent_credential=grant_chain(chain["g1"], chain["g2"]))
    links = leaf["credentialSubject"]["delegationChain"]
    del links[0]["parentCredential"]
    links[1]["parentCredential"] = json.dumps(chain["g2"])
    links.append("not a link")
    empty = CredentialDelegationLink(issuer="", subject="", intent={})
    assert Credential(leaf).delegation_chain == [empty, empty, empty]
    leaf["credentialSubject"]["delegationChain"] = {"not": "a list"}
    assert Credential(leaf).delegation_chain == []
    leaf["credentialSubject"] = "subject"
    assert Credential(leaf).delegation_chain == []


def test_credential_verify_takes_trusted_roots(p, chain, _home):
    from vouch.credential import Credential

    root, b = p["root"], p["b"]
    leaf = b.sign(intent=_ci(), parent_credential=grant_chain(chain["g1"], chain["g2"]))
    wrapped = Credential(leaf)
    ok, _ = wrapped.verify(allow_did_resolution=False)
    assert not ok
    ok, passport = wrapped.verify(allow_did_resolution=False, trusted_root=[root.did])
    assert ok and passport.delegation_chain[0].issuer == root.did
    ok, _ = wrapped.verify(allow_did_resolution=False, trusted_root=[p["root2"].did])
    assert not ok


def test_trifecta_reads_capabilities_from_each_grant(p, chain):
    from vouch.tools.trifecta import analyze_credential, capabilities_from_credential

    root, a, b = p["root"], p["a"], p["b"]
    g1 = _raw(root, _gi(a.did, action="read_email"), scope=["calendar"])
    g2 = a.sign(intent=_gi(b.did, action="read_email"), parent_credential=g1)
    leaf = b.sign(intent=_ci(action="read_email"), parent_credential=grant_chain(g1, g2))
    caps = capabilities_from_credential(leaf)
    # The credential's own fields, then each grant's, root first.
    assert caps == ["read_email", "calendar", CAL] * 2 + ["calendar"] + [
        "read_email",
        "calendar",
        CAL,
    ]
    # Lying link fields (an exfiltration intent and scope) add nothing.
    lying = copy.deepcopy(leaf)
    links = _lying_links(lying["credentialSubject"]["delegationChain"], p)
    lying["credentialSubject"]["delegationChain"] = links
    assert capabilities_from_credential(lying) == caps
    assert not analyze_credential(lying).lethal
    # A grant's scope is read. A link without its grant gives no answer.
    links[0]["parentCredential"]["credentialSubject"]["scope"] = ["http_post"]
    g2_names = caps[-3:]
    assert capabilities_from_credential(lying) == (
        ["read_email", "calendar", CAL] * 2 + ["http_post"] + g2_names
    )
    del links[1]["parentCredential"]
    with pytest.raises(ValueError, match="link 2 of its delegation chain, could not be read"):
        capabilities_from_credential(lying)


# ---------------------------------------------------------------------------
# The command line and the MCP tools: sub-grant notes, lists, headers
# ---------------------------------------------------------------------------


def _empty_digest_grant(p) -> dict:
    a, b = p["a"], p["b"]
    return _raw(a, _gi(b.did), parentGrantDigest="", valid_seconds=600)


def test_cli_verify_notes_a_sub_grant_with_an_empty_digest(p, _home, capsys):
    path = _home / "empty.json"
    grant = _empty_digest_grant(p)
    path.write_text(json.dumps(grant))
    capsys.readouterr()
    assert cli.main(["verify", "--trust", grant["issuer"], str(path)]) == 0
    assert f"   {SUB_GRANT_NOTE}\n" in capsys.readouterr().out
    assert cli.main(["verify", "--trust", grant["issuer"], str(path), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["parent_grant_digest"] == ""


def test_cli_sign_refuses_a_header_for_a_sub_grant(p, chain, _home, capsys):
    b, c = p["b"], p["c"]
    handed = _home / "chain.json"
    handed.write_text(json.dumps(grant_chain(chain["g1"], chain["g2"])))
    capsys.readouterr()
    argv = ["sign", json.dumps(_gi(c.did)), "--json", "--parent", str(handed), "--header"]
    assert cli.main([*argv, *_who(b)]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    # The refusal is unchanged; a fixed "What to do:" line follows it.
    refusal, _, advice = captured.err.partition("What to do: ")
    assert refusal == (
        "Error: --header sends one credential; a sub-grant's output is a grant chain "
        "(a JSON list). Drop --header.\n"
    )
    assert advice.endswith("\n") and advice.count("\n") == 1
    # A credential signed under the chain still goes in a header.
    argv = ["sign", json.dumps(_ci()), "--json", "--parent", str(handed), "--header"]
    assert cli.main([*argv, *_who(b)]) == 0
    out = capsys.readouterr().out
    assert out.startswith("Vouch-Credential: {")
    # So does a root grant (no parent).
    assert cli.main(["sign", json.dumps(_gi(c.did)), "--json", "--header", *_who(b)]) == 0
    assert capsys.readouterr().out.startswith("Vouch-Credential: {")


def test_cli_sign_names_a_parent_with_no_jcs_form(p, _home, capsys):
    root, a, b = p["root"], p["a"], p["b"]
    path = _home / "nan.json"
    path.write_text(json.dumps(_nan_grant(root, _gi(a.did))))
    assert "NaN" in path.read_text()
    capsys.readouterr()
    assert (
        cli.main(["sign", json.dumps(_gi(b.did)), "--json", "--parent", str(path), *_who(a)]) == 1
    )
    refusal, _, advice = capsys.readouterr().err.partition("What to do: ")
    assert refusal == f"Error: {PLAIN_JSON}\n"
    assert advice.endswith("\n") and advice.count("\n") == 1


def test_mcp_verify_on_a_list_says_what_to_pass(chain):
    pytest.importorskip("mcp", reason="MCP SDK not installed")
    from vouch.delegation.grants import JSON_LIST_HINT
    from vouch.servers import mcp_signer as server

    for value in (grant_chain(chain["g1"], chain["g2"]), []):
        out = server.verify(json.dumps(value))
        assert out == f"REJECTED: the credential must be a JSON object\n  {JSON_LIST_HINT}"
    # Other JSON that is not an object gets no hint.
    refusal, _, advice = server.verify('"x"').partition("\nWhat to do: ")
    assert refusal == "REJECTED: the credential must be a JSON object"
    assert advice and "\n" not in advice


def test_mcp_verify_notes_a_sub_grant_with_an_empty_digest(p, monkeypatch):
    pytest.importorskip("mcp", reason="MCP SDK not installed")
    from vouch.servers import mcp_signer as server

    server._amend_policy(trust={"issuers": p["a"].did})
    out = server.verify(
        json.dumps(_empty_digest_grant(p)),
        public_key=p["a"].get_public_key_multikey(),
        trusted_issuers=p["a"].did,
    )
    assert out.startswith("VERIFIED")
    assert out.endswith(f"\n  {SUB_GRANT_NOTE}")


def test_mcp_delegate_names_a_parent_with_no_jcs_form(p, monkeypatch, tmp_path):
    pytest.importorskip("mcp", reason="MCP SDK not installed")
    from vouch.autosign import reset_default_signer
    from vouch.servers import mcp_signer as server

    root, a, b = p["root"], p["a"], p["b"]
    monkeypatch.setenv("VOUCH_KEY", a._key.export_private())
    monkeypatch.setenv("VOUCH_DID", a.did)
    # delegate hands on only what the rules allow this server's DID, and
    # only to a delegatee the rules allow the same.
    rules = _mcp_rules(tmp_path, a.did, b.did)
    server._use_policy(rules)
    reset_default_signer()
    try:
        out = server.delegate(
            action="read",
            target="calendar",
            resource=CAL,
            to=b.did,
            parent=json.dumps(_nan_grant(root, _gi(a.did))),
        )
    finally:
        reset_default_signer()
        server._policy_cache.clear()
    assert out == f"Error issuing delegation: {PLAIN_JSON}"


def _mcp_rules(tmp_path, did, delegatee):
    """A rules file letting ``did`` hand on read access to the calendar, and
    ``delegatee`` receive it."""
    allow = [{"action": "read", "target": "calendar", "resource": "**"}]
    blocks = [{"did": d, "allow": allow} for d in (did, delegatee)]
    path = tmp_path / "rules.json"
    # The delegate tool issues grants only with signing.allowGrants on.
    path.write_text(json.dumps({"version": 1, "signing": {"allowGrants": True}, "rules": blocks}))
    return str(path)


# ---------------------------------------------------------------------------
# The proof value a link binds to, and what a digest error keeps
# ---------------------------------------------------------------------------


NOT_TEXT = [5, 2.5, None, True, {"v": "z"}, ["z"]]
NOT_TEXT_IDS = ["number", "float", "null", "bool", "object", "list"]


@pytest.mark.parametrize("value", NOT_TEXT, ids=NOT_TEXT_IDS)
def test_a_proof_value_that_is_not_a_string_binds_as_empty(p, chain, value):
    from vouch.delegation.grants import chain_links
    from vouch.signer import _parent_proof_binding_value

    eddsa = data_integrity.CRYPTOSUITE_ID
    single = {"proof": {"cryptosuite": eddsa, "proofValue": value}}
    in_set = {
        "proof": [
            {"cryptosuite": "mldsa44-jcs-2024", "proofValue": "zML"},
            {"cryptosuite": eddsa, "proofValue": value},
        ]
    }
    fallback = {
        "proof": [
            {"cryptosuite": "other", "proofValue": value},
            {"cryptosuite": "other", "proofValue": "zNext"},
        ]
    }
    assert _parent_proof_binding_value(single) == ""
    assert _parent_proof_binding_value(in_set) == ""
    assert _parent_proof_binding_value(fallback) == "zNext"
    only = {"proof": [{"cryptosuite": "other", "proofValue": value}, "not a proof"]}
    assert _parent_proof_binding_value(only) == ""
    # The signer builds the link with an empty binding instead of raising.
    grant = copy.deepcopy(chain["g1"])
    grant["proof"]["proofValue"] = value
    link = chain_links([grant], _ci())[0]
    assert link["parentProofValue"] == ""
    # Readers and verifiers refuse or read it as empty, never raise.
    from vouch.credential import Credential

    leaf = p["a"].sign(intent=_ci(), parent_credential=chain["g1"], valid_seconds=60)
    leaf["credentialSubject"]["delegationChain"][0]["parentCredential"] = grant
    assert Credential(leaf).delegation_chain[0].parent_proof_value == ""
    assert verify_delegation_chain(leaf, trusted_root=[p["root"].did]) is not None


def test_the_binding_reads_no_proof_as_empty():
    from vouch.signer import _parent_proof_binding_value

    for grant in ({}, {"proof": None}, {"proof": "z"}, {"proof": []}, "not a grant"):
        assert _parent_proof_binding_value(grant) == ""
    assert _parent_proof_binding_value({"proof": {"proofValue": "z" * 90}}) == "z" * 90


def test_a_digest_error_keeps_no_cause():
    with pytest.raises(GrantDigestError) as e:
        grant_digest({"x": float("nan")})
    assert e.value.__cause__ is None
    assert e.value.__suppress_context__


def test_a_parent_with_no_jcs_form_keeps_no_cause(p):
    root, a, b = p["root"], p["a"], p["b"]
    with pytest.raises(ValueError) as e:
        a.sign(intent=_gi(b.did), parent_credential=_nan_grant(root, _gi(a.did)))
    assert str(e.value) == PLAIN_JSON
    assert e.value.__cause__ is None and e.value.__suppress_context__


def test_a_credential_link_copies_the_intent_and_cuts_the_binding_to_64():
    from vouch.credential import _link_from_grant

    grant = {
        "issuer": "did:key:zIssuer",
        "proof": {"proofValue": "z" + "a" * 100},
        "credentialSubject": {"intent": {"delegatee": "did:key:zB", "nested": {"k": [1]}}},
    }
    link = _link_from_grant(grant)
    assert link.parent_proof_value == ("z" + "a" * 100)[:64]
    link.intent["nested"]["k"].append(2)
    assert grant["credentialSubject"]["intent"]["nested"]["k"] == [1]
    assert _link_from_grant({"credentialSubject": {"intent": {}}}).parent_proof_value == ""
