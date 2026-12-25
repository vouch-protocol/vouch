"""
One name for one thing: the shared names, in Python.

``test-vectors/names/names.json`` lists the name every Vouch Protocol SDK uses
for each shared thing, and where it is in each language. These tests hold the
Python side:

- every Python name in the list exists, and the earlier name beside it still
  does;
- the earlier and the shared spelling give the same answer, for a good and a
  bad input;
- giving both in one call is refused, before the credential is read;
- an empty list trusts nobody;
- the signatures a call makes are checked by name (Ed25519, ML-DSA-44,
  SLH-DSA), with and without an SLH-DSA key.
"""

from __future__ import annotations

import asyncio
import copy
import importlib
import inspect
import json
import re
import struct
from pathlib import Path

import pytest

import vouch
from vouch import AgentIdentity, Verifier
from vouch._names import BOTH_TRUSTED_ROOTS, both_given, one_of, switch_of
from vouch.credential import Credential
from vouch.crypto import data_integrity_hybrid
from vouch.identity import fleet, root_of_trust
from vouch.keys import generate_identity
from vouch.signer import Signer
from vouch.verifier import verify_delegation_chain

NAMES = Path(__file__).resolve().parent.parent / "test-vectors" / "names" / "names.json"

ED = "eddsa-jcs-2022"
ML = "mldsa44-jcs-2024"
SLH = "slhdsa128-jcs-2024"

INTENT = {"action": "read", "target": "reports-api", "resource": "reports/q3"}
OFFLINE = {"allow_did_resolution": False, "replay_store": False}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _signer(slh: bool = False) -> Signer:
    """A fresh did:key signer, with an SLH-DSA key when asked."""
    signer = Signer.from_keypair(root_of_trust.generate_did_key_identity())
    if slh:
        signer._set_slhdsa128_keypair(data_integrity_hybrid.generate_slhdsa128_keypair())
    return signer


def _web_signer(domain: str):
    """A did:web signer and its public JWK (its key is known only when given)."""
    keys = generate_identity(domain)
    return Signer(private_key=keys.private_key_jwk, did=keys.did), keys.public_key_jwk


def _suites(credential) -> list:
    """The cryptosuites of a credential's proofs, in order."""
    proof = credential["proof"]
    return [p["cryptosuite"] for p in (proof if isinstance(proof, list) else [proof])]


def _answer(outcome) -> tuple:
    return outcome.valid, outcome.reason, outcome.code


class _Chain:
    """A root that granted an agent, and credentials the agent signs under it."""

    def __init__(self) -> None:
        self.root, self.agent, self.other = _signer(), _signer(), _signer()
        self.grant = self.root.sign(
            intent=dict(INTENT, delegatee=self.agent.did), valid_seconds=3600
        )

    def leaf(self) -> dict:
        return self.agent.sign(intent=INTENT, parent_credential=self.grant)

    def tampered(self) -> dict:
        leaf = copy.deepcopy(self.leaf())
        leaf["credentialSubject"]["intent"]["resource"] = "reports/q4"
        return leaf


@pytest.fixture
def chain() -> _Chain:
    return _Chain()


def _load_names() -> dict:
    return json.loads(NAMES.read_text(encoding="utf-8"))


def _resolve(path: str):
    """The object a dotted path names: a module, or something inside one."""
    parts = path.split(".")
    for cut in range(len(parts), 0, -1):
        try:
            found = importlib.import_module(".".join(parts[:cut]))
        except ImportError:
            continue
        for part in parts[cut:]:
            found = getattr(found, part)
        return found
    raise ImportError(path)


def _python_entries():
    for row in _load_names()["linked"]:
        for entry in row.get("python", []):
            yield pytest.param(row["row"], entry, id=f"{row['row']}-{entry['of']}-{entry['name']}")


# ---------------------------------------------------------------------------
# The list itself
# ---------------------------------------------------------------------------


def test_the_list_has_every_linked_name_and_every_look_alike():
    names = _load_names()
    assert [row["row"] for row in names["linked"]] == list(range(1, 20))
    assert [row["row"] for row in names["apart"]] == list(range(1, 30))
    languages = set(names["languages"])
    for row in names["linked"]:
        assert row["concept"] and row["shared"]
        listed = languages & set(row)
        assert listed, row["row"]
        for language in listed:
            for entry in row[language]:
                assert entry["name"] and entry["kind"] in names["kinds"], (row["row"], entry)
                # An entry is new, or it was there before: never both.
                assert not (entry.get("already") and entry.get("old")), (row["row"], entry)
    for row in names["apart"]:
        assert len(row["names"]) >= 1 and row["difference"]
    assert names["bothGiven"]["trustedRoot"] == BOTH_TRUSTED_ROOTS


def test_the_list_is_written_in_plain_words():
    text = NAMES.read_text(encoding="utf-8")
    assert "\u2014" not in text and "\u2013" not in text
    lowered = text.lower()
    assert "not just" not in lowered and "not only" not in lowered


@pytest.mark.parametrize("row, entry", _python_entries())
def test_every_python_name_exists(row, entry):
    owner = _resolve(entry["of"])
    name, old = entry["name"], entry.get("old")
    if entry["kind"] == "option":
        parameters = list(inspect.signature(owner).parameters)
        assert name in parameters, f"{entry['of']} has no {name}"
        if old is not None:
            # The earlier name keeps working, in its place. The shared name
            # was added after it.
            assert old in parameters, f"{entry['of']} lost {old}"
            assert parameters.index(name) > parameters.index(old)
    elif entry["kind"] == "field":
        outcome = vouch.verify("not a credential", replay_store=False)
        assert isinstance(outcome, owner) and hasattr(outcome, name)
    else:
        assert hasattr(owner, name), f"{entry['of']} has no {name}"
        if old is not None:
            # One object, two names.
            assert getattr(owner, name) is getattr(owner, old)


def test_names_left_out_on_purpose_are_not_there():
    for entry in _load_names()["notAdded"]["python"]:
        assert not hasattr(_resolve(entry["of"]), entry["name"]), entry


def test_look_alikes_stay_apart():
    # Passport and CredentialPassport are two types.
    assert vouch.Passport is not vouch.CredentialPassport
    # default_expiry_seconds is set once on an identity. valid_seconds is the
    # lifetime of one credential. Both stay, each in its own place.
    maker = inspect.signature(Signer.__init__).parameters
    call = inspect.signature(Signer.sign).parameters
    assert "default_expiry_seconds" in maker and "valid_seconds" not in maker
    assert "valid_seconds" in call and "default_expiry_seconds" not in call
    signer = Signer.from_keypair(
        root_of_trust.generate_did_key_identity(), default_expiry_seconds=600
    )
    from vouch import timefmt

    def lifetime(credential) -> float:
        start = timefmt.parse_protocol_time(credential["validFrom"])
        return (timefmt.parse_protocol_time(credential["validUntil"]) - start).total_seconds()

    assert lifetime(signer.sign(INTENT)) == 600
    assert lifetime(signer.sign(INTENT, valid_seconds=60)) == 60
    # The identity chain check takes the one root and the key map together.
    chain_check = inspect.signature(root_of_trust.verify_identity_chain).parameters
    assert {"trusted_root", "trusted_roots", "pinned_keys"} <= set(chain_check)


# ---------------------------------------------------------------------------
# The helper
# ---------------------------------------------------------------------------


def test_one_of_gives_the_value_that_was_given():
    assert one_of("new", None, "old", None) is None
    assert one_of("new", "a", "old", None) == "a"
    assert one_of("new", None, "old", "b") == "b"
    # An empty list, an empty map and False are given.
    assert one_of("new", [], "old", None) == []
    assert one_of("new", None, "old", {}) == {}
    assert one_of("new", False, "old", None) is False


@pytest.mark.parametrize("new, old", [("a", "b"), ([], []), ({}, []), (0, ""), (False, False)])
def test_one_of_refuses_both(new, old):
    with pytest.raises(TypeError, match="give this once, as new or old, not both"):
        one_of("new", new, "old", old)
    with pytest.raises(TypeError) as refused:
        one_of("trusted_root", new, "trusted_roots", old)
    assert str(refused.value) == BOTH_TRUSTED_ROOTS


def test_the_refusal_texts_are_fixed():
    assert BOTH_TRUSTED_ROOTS == (
        "name the trusted root once, as trusted_root or trusted_roots, not both"
    )
    assert both_given("post_quantum", "hybrid") == (
        "give this once, as post_quantum or hybrid, not both"
    )


def test_switch_of_reads_a_yes_or_no_option():
    assert switch_of("new", None, "old", False) is False
    assert switch_of("new", None, "old", True) is True
    assert switch_of("new", True, "old", False) is True
    assert switch_of("new", False, "old", False) is False
    for given in (True, False):
        with pytest.raises(TypeError, match="give this once, as new or old, not both"):
            switch_of("new", given, "old", True)


# ---------------------------------------------------------------------------
# Row 1: who you trust to start a chain, in verify
# ---------------------------------------------------------------------------


def _verify_calls():
    """Each verify call that takes the trusted root, as ``call(credential, **roots)``."""
    return {
        "vouch.verify": lambda cred, **roots: vouch.verify(cred, **roots, **OFFLINE),
        "Verifier.verify": lambda cred, **roots: Verifier.verify(cred, **roots, **OFFLINE),
        "check_vouch_credential": lambda cred, **roots: Verifier(**OFFLINE).check_vouch_credential(
            cred, **roots
        ),
        "acheck_vouch_credential": lambda cred, **roots: asyncio.run(
            Verifier(**OFFLINE).acheck_vouch_credential(cred, **roots)
        ),
        "Verifier.averify": lambda cred, **roots: asyncio.run(
            Verifier.averify(cred, **roots, **OFFLINE)
        ),
        "Verifier()": lambda cred, **roots: Verifier(**roots, **OFFLINE).check_vouch_credential(
            cred
        ),
    }


@pytest.mark.parametrize("name", list(_verify_calls()))
def test_verify_gives_the_same_answer_under_both_names(chain, name):
    call = _verify_calls()[name]
    key = chain.root.get_public_key_multikey()
    as_map = {chain.root.did: key}
    # Verifier(trusted_roots=) takes a map only, as before.
    old_good = as_map if name == "Verifier()" else [chain.root.did]
    old_other = (
        {chain.other.did: chain.other.get_public_key_multikey()}
        if name == "Verifier()"
        else [chain.other.did]
    )
    old_empty = {} if name == "Verifier()" else []

    # A good credential: accepted under the earlier name and under every
    # form of the shared one.
    accepted = _answer(call(chain.leaf(), trusted_roots=old_good))
    assert accepted == (True, None, None)
    for form in (chain.root.did, [chain.root.did], (chain.root.did,), as_map):
        assert _answer(call(chain.leaf(), trusted_root=form)) == accepted

    # A root that did not start this chain: refused, the same way.
    refused = _answer(call(chain.leaf(), trusted_roots=old_other))
    assert refused[0] is False and refused[2] == "untrusted_principal"
    assert _answer(call(chain.leaf(), trusted_root=chain.other.did)) == refused
    assert _answer(call(chain.leaf(), trusted_root=[chain.other.did])) == refused

    # An empty list trusts nobody.
    nobody = _answer(call(chain.leaf(), trusted_roots=old_empty))
    assert nobody[0] is False and nobody[2] == "untrusted_principal"
    for empty in ([], (), {}):
        assert _answer(call(chain.leaf(), trusted_root=empty)) == nobody

    # A tampered credential is refused under both names.
    bad = chain.tampered()
    tampered = _answer(call(bad, trusted_roots=old_good))
    assert tampered[0] is False
    assert _answer(call(bad, trusted_root=chain.root.did)) == tampered


@pytest.mark.parametrize("name", list(_verify_calls()))
@pytest.mark.parametrize("credential", ["good", "not json", None])
def test_verify_refuses_both_names_before_it_reads_the_credential(chain, name, credential):
    call = _verify_calls()[name]
    cred = chain.leaf() if credential == "good" else credential
    for new, old in (
        (chain.root.did, {chain.root.did: chain.root.get_public_key_multikey()}),
        ([], {}),
        ({}, {}),
    ):
        with pytest.raises(TypeError) as refused:
            call(cred, trusted_root=new, trusted_roots=old)
        assert str(refused.value) == BOTH_TRUSTED_ROOTS


def test_a_wrong_key_for_the_root_is_refused_under_both_names(chain):
    wrong = {chain.root.did: chain.other.get_public_key_multikey()}
    old = _answer(vouch.verify(chain.leaf(), trusted_roots=wrong, **OFFLINE))
    new = _answer(vouch.verify(chain.leaf(), trusted_root=wrong, **OFFLINE))
    assert old == new and old[0] is False


def test_a_credential_is_used_once_under_the_shared_name(chain):
    leaf = chain.leaf()
    first = vouch.verify(leaf, trusted_root=chain.root.did, allow_did_resolution=False)
    again = vouch.verify(leaf, trusted_root=chain.root.did, allow_did_resolution=False)
    assert first.valid and not again.valid
    assert again.code == "nonce_replay"
    # The earlier name sees the same memory.
    third = vouch.verify(leaf, trusted_roots=[chain.root.did], allow_did_resolution=False)
    assert _answer(third) == _answer(again)


@pytest.mark.parametrize("bad", [5, [5], [None], {5: "key"}, object()])
def test_a_root_that_is_not_text_is_a_type_error_under_both_names(chain, bad):
    with pytest.raises(TypeError) as old:
        vouch.verify(chain.leaf(), trusted_roots=bad, **OFFLINE)
    with pytest.raises(TypeError) as new:
        vouch.verify(chain.leaf(), trusted_root=bad, **OFFLINE)
    assert str(old.value) == str(new.value)


@pytest.mark.parametrize("bad", ["", " yourcompany.com", ["not a domain!"], ["10.0.0.1"]])
def test_a_root_that_is_no_did_or_domain_is_refused_under_both_names(chain, bad):
    with pytest.raises(ValueError) as old:
        vouch.verify(chain.leaf(), trusted_roots=bad, **OFFLINE)
    with pytest.raises(ValueError) as new:
        vouch.verify(chain.leaf(), trusted_root=bad, **OFFLINE)
    assert str(old.value) == str(new.value)
    with pytest.raises(ValueError):
        Verifier(trusted_root=bad)


def test_a_bare_domain_means_its_did_web():
    assert Verifier(trusted_root="yourcompany.com")._root_dids == ["did:web:yourcompany.com"]
    assert Verifier(trusted_root=["a.example", "did:web:b.example"])._root_dids == [
        "did:web:a.example",
        "did:web:b.example",
    ]


def test_a_verifier_given_a_did_alone_holds_no_key_for_it(chain):
    # The root signs a credential of its own (no chain).
    own = chain.root.sign(intent=INTENT)
    key = chain.root.get_public_key_multikey()
    strict = {"require_trusted_issuer": True, **OFFLINE}
    with_key = Verifier(trusted_root={chain.root.did: key}, **strict)
    assert with_key.check_vouch_credential(own).valid
    # A DID given without a key may start a chain, and brings no key: with
    # require_trusted_issuer the issuer is still refused.
    did_only = Verifier(trusted_root=chain.root.did, **strict)
    assert not did_only.check_vouch_credential(chain.root.sign(intent=INTENT)).valid
    assert not did_only.check_vouch_credential(chain.leaf()).valid
    # Without that setting the DID may start a chain.
    assert Verifier(trusted_root=chain.root.did, **OFFLINE).check_vouch_credential(chain.leaf())[0]


def test_a_verifier_with_no_roots_and_one_with_an_empty_list_are_different(chain):
    def own():
        return chain.root.sign(intent=INTENT)

    # No roots named: a credential without a chain is checked on its own.
    unset = Verifier(**OFFLINE)
    assert unset._roots_given is False
    assert unset.check_vouch_credential(own(), require_pinned_did_key=False).valid
    # An empty list or map names roots, and there are none: nobody is trusted,
    # with or without a chain. The earlier name answers the same.
    old = Verifier(trusted_roots={}, **OFFLINE)
    for empty in ([], (), {}):
        new = Verifier(trusted_root=empty, **OFFLINE)
        assert new._roots_given is True and old._roots_given is True
        for make in (chain.leaf, own):
            for pinned in (True, False):
                answer = _answer(new.check_vouch_credential(make(), require_pinned_did_key=pinned))
                assert answer == _answer(
                    old.check_vouch_credential(make(), require_pinned_did_key=pinned)
                )
                assert answer[0] is False
        assert new.check_vouch_credential(own()).code == "delegation_chain_required"


def test_a_call_can_name_its_own_root_on_a_verifier_that_has_others(chain):
    verifier = Verifier(trusted_root=chain.other.did, **OFFLINE)
    assert not verifier.check_vouch_credential(chain.leaf()).valid
    old = verifier.check_vouch_credential(chain.leaf(), trusted_roots=[chain.root.did])
    new = verifier.check_vouch_credential(chain.leaf(), trusted_root=chain.root.did)
    assert _answer(old) == _answer(new) == (True, None, None)
    # add_trusted_root is already singular and works as before.
    verifier.add_trusted_root(chain.root.did, chain.root.get_public_key_jwk())
    assert verifier.check_vouch_credential(chain.leaf()).valid


def test_verify_delegation_chain_under_both_names(chain):
    leaf = chain.leaf()
    assert verify_delegation_chain(leaf, trusted_roots=[chain.root.did]) is None
    as_map = {chain.root.did: chain.root.get_public_key_multikey()}
    assert verify_delegation_chain(leaf, trusted_roots=as_map) is None
    for form in (chain.root.did, [chain.root.did], as_map):
        assert verify_delegation_chain(leaf, trusted_root=form) is None
    # The wrong key for the root, and a tampered credential: the same answer.
    wrong = {chain.root.did: chain.other.get_public_key_multikey()}
    assert verify_delegation_chain(leaf, trusted_root=wrong) is not None
    assert verify_delegation_chain(leaf, trusted_root=wrong) == verify_delegation_chain(
        leaf, trusted_roots=wrong
    )
    forged = copy.deepcopy(leaf)
    link = forged["credentialSubject"]["delegationChain"][0]
    link["parentCredential"]["credentialSubject"]["intent"]["resource"] = "everything"
    assert verify_delegation_chain(forged, trusted_root=chain.root.did) is not None
    assert verify_delegation_chain(forged, trusted_root=chain.root.did) == (
        verify_delegation_chain(forged, trusted_roots=[chain.root.did])
    )
    for kwargs in (
        {},
        {"trusted_roots": []},
        {"trusted_root": []},
        {"trusted_root": {}},
        {"trusted_roots": [chain.other.did]},
        {"trusted_root": chain.other.did},
    ):
        assert verify_delegation_chain(leaf, **kwargs) == "untrusted_principal", kwargs
    for cred in (leaf, "not json"):
        with pytest.raises(TypeError) as refused:
            verify_delegation_chain(cred, trusted_root=[], trusted_roots=[])
        assert str(refused.value) == BOTH_TRUSTED_ROOTS


def test_the_identity_object_verifies_under_both_names():
    boss, helper, other = (AgentIdentity(persist=False) for _ in range(3))
    grant = boss.delegate(action="read", target="reports-api", resource="reports", to=helper.did)

    def leaf():
        return helper.sign(INTENT, parent_credential=grant)

    def check(cred, **roots):
        return _answer(other.verify(cred, allow_did_resolution=False, **roots))

    assert check(leaf(), trusted_roots=[boss.did]) == check(leaf(), trusted_root=boss.did)
    assert check(leaf(), trusted_root=[boss.did])[0] is True
    assert check(leaf(), trusted_roots=[]) == check(leaf(), trusted_root=[])
    assert check(leaf(), trusted_root=[])[0] is False
    assert check(leaf(), trusted_roots=[other.did]) == check(leaf(), trusted_root=other.did)
    assert check(leaf(), trusted_root=other.did)[0] is False
    for who in (helper, other):  # its own credential, and someone else's
        with pytest.raises(TypeError) as refused:
            who.verify(leaf(), trusted_root=boss.did, trusted_roots=[boss.did])
        assert str(refused.value) == BOTH_TRUSTED_ROOTS


def test_a_credential_object_verifies_under_both_names(chain):
    def check(**roots):
        return _answer(Credential(chain.leaf()).verify(allow_did_resolution=False, **roots))

    assert check(trusted_roots=[chain.root.did]) == check(trusted_root=chain.root.did)
    assert check(trusted_root=chain.root.did)[0] is True
    assert check(trusted_roots=[]) == check(trusted_root=[])
    assert check(trusted_root=[])[0] is False
    with pytest.raises(TypeError) as refused:
        Credential(chain.leaf()).verify(trusted_root=[], trusted_roots=[])
    assert str(refused.value) == BOTH_TRUSTED_ROOTS


def test_a_policy_and_the_shared_name_work_together(chain):
    policy = {"version": 1, "trust": {"issuers": [chain.agent.did], "roots": [chain.other.did]}}

    def check(**roots):
        return _answer(vouch.verify(chain.leaf(), policy=policy, **roots, **OFFLINE))

    # The policy's own roots do not start this chain. The roots of the call do.
    assert check()[0] is False
    assert check(trusted_roots=[chain.root.did]) == check(trusted_root=chain.root.did)
    assert check(trusted_root=chain.root.did)[0] is True
    with pytest.raises(TypeError) as refused:
        vouch.verify(chain.leaf(), policy=policy, trusted_root=[], trusted_roots=[])
    assert str(refused.value) == BOTH_TRUSTED_ROOTS


# ---------------------------------------------------------------------------
# Row 1, the model helpers
# ---------------------------------------------------------------------------


def _make_safetensors(path, data: bytes = b"\x00\x00\x00\x00") -> None:
    header = {"t": {"dtype": "F32", "shape": [1], "data_offsets": [0, len(data)]}}
    encoded = json.dumps(header, separators=(",", ":")).encode("utf-8")
    with open(path, "wb") as f:
        f.write(struct.pack("<Q", len(encoded)))
        f.write(encoded)
        f.write(data)


def _model_checks(tmp_path, signer):
    from vouch.integrations.mlflow import sign_model, verify_model
    from vouch.integrations.safetensors import sign_safetensors, verify_safetensors

    model = tmp_path / "model.bin"
    model.write_bytes(b"weights")
    credential = sign_model(signer, str(model))
    tensors = tmp_path / "model.safetensors"
    _make_safetensors(str(tensors))
    sign_safetensors(signer, str(tensors))
    return {
        "verify_model": (
            lambda **kw: verify_model(str(model), credential, allow_did_resolution=False, **kw),
            lambda: model.write_bytes(b"other weights"),
        ),
        "verify_safetensors": (
            lambda **kw: verify_safetensors(str(tensors), allow_did_resolution=False, **kw),
            lambda: tensors.write_bytes(tensors.read_bytes()[:-1] + b"\x01"),
        ),
    }


@pytest.mark.parametrize("name", ["verify_model", "verify_safetensors"])
def test_a_model_verifies_under_both_names(tmp_path, name):
    signer, other = _signer(), _signer()
    check, change_the_file = _model_checks(tmp_path, signer)[name]

    good = _answer(check(trusted_roots=[signer.did]))
    assert good == (True, None, None)
    for form in (signer.did, [signer.did], {signer.did: signer.get_public_key_multikey()}):
        assert _answer(check(trusted_root=form)) == good
    # Another root: refused the same way.
    assert _answer(check(trusted_roots=[other.did])) == _answer(check(trusted_root=other.did))
    assert check(trusted_root=other.did).valid is False
    # An empty list trusts nobody, and the reason keeps its words.
    for empty in ([], {}, ""):
        assert _answer(check(trusted_roots=empty)) == _answer(check(trusted_root=empty))
        assert check(trusted_root=empty).valid is False
    assert check(trusted_root=[]).reason == (
        "trusted_roots is empty: name at least one DID or domain you trust"
    )
    # Something that is no DID is refused the same way.
    assert _answer(check(trusted_roots=[5])) == _answer(check(trusted_root=[5]))
    assert check(trusted_root=[5]).valid is False
    with pytest.raises(TypeError) as refused:
        check(trusted_root=signer.did, trusted_roots=[signer.did])
    assert str(refused.value) == BOTH_TRUSTED_ROOTS
    # A changed file is refused under both names.
    change_the_file()
    assert _answer(check(trusted_roots=[signer.did])) == _answer(check(trusted_root=signer.did))
    assert check(trusted_root=signer.did).valid is False


# ---------------------------------------------------------------------------
# Row 2: who may issue the first credential, in the fleet check
# ---------------------------------------------------------------------------


_OWN = object()


class _Fleet:
    def __init__(self) -> None:
        self.root, self.device, self.other = _signer(), _signer(), _signer()
        self.grant = fleet.enroll_device(
            self.root,
            device_did=self.device.did,
            action="read",
            target="reports-api",
            resource="reports",
        )
        self.key = self.root.get_public_key_multikey()

    def chain(self) -> list:
        return [self.grant, self.device.sign(intent=INTENT, parent_credential=self.grant)]

    def check(self, credentials=_OWN, **roots):
        result = fleet.verify_delegated_chain(
            self.chain() if credentials is _OWN else credentials,
            allow_did_resolution=False,
            replay_store=False,
            **roots,
        )
        return result.ok, result.reason, result.code


def test_the_fleet_check_gives_the_same_answer_under_both_names():
    f = _Fleet()
    good = f.check(trusted_roots={f.root.did: f.key})
    assert good == (True, None, None)
    # The shared name takes the map, one DID or a list of DIDs.
    for form in ({f.root.did: f.key}, f.root.did, [f.root.did], (f.other.did, f.root.did)):
        assert f.check(trusted_root=form) == good
    # A root that did not issue the first credential.
    wrong = f.check(trusted_roots={f.other.did: f.other.get_public_key_multikey()})
    assert wrong[0] is False and wrong[2] == "untrusted_principal"
    assert f.check(trusted_root={f.other.did: f.other.get_public_key_multikey()}) == wrong
    assert f.check(trusted_root=f.other.did) == wrong
    assert f.check(trusted_root=[f.other.did]) == wrong
    # Nobody named, and an empty list or map: nothing passes.
    nobody = f.check(trusted_roots={})
    assert nobody == wrong
    for empty in ({}, [], ()):
        assert f.check(trusted_root=empty) == nobody
    assert f.check() == nobody


def test_the_fleet_check_refuses_bad_chains_the_same_under_both_names():
    f = _Fleet()
    # The wrong key for the root.
    wrong_key = {f.root.did: f.other.get_public_key_multikey()}
    assert f.check(trusted_roots=wrong_key) == f.check(trusted_root=wrong_key)
    assert f.check(trusted_root=wrong_key)[0] is False
    # A tampered action.
    tampered = f.chain()
    tampered[1] = copy.deepcopy(tampered[1])
    tampered[1]["credentialSubject"]["intent"]["resource"] = "reports/q4"
    old = f.check(tampered, trusted_roots={f.root.did: f.key})
    assert old[0] is False
    for form in ({f.root.did: f.key}, f.root.did, [f.root.did]):
        assert f.check(tampered, trusted_root=form) == old
    # A tampered grant, with the root trusted by its DID alone: the key read
    # from the DID refuses it.
    forged = f.chain()
    forged[0] = copy.deepcopy(forged[0])
    forged[0]["credentialSubject"]["intent"]["resource"] = "everything"
    assert f.check(forged, trusted_root=f.root.did)[0] is False
    # A grant another key signed, under the root's name.
    fake = copy.deepcopy(f.grant)
    fake["proof"] = f.other.sign(intent=dict(INTENT, delegatee=f.device.did))["proof"]
    assert f.check([fake, f.chain()[1]], trusted_root=f.root.did)[0] is False
    # Not a chain at all.
    for junk in ([], None, 5, ["text"]):
        assert f.check(junk, trusted_roots={f.root.did: f.key}) == f.check(
            junk, trusted_root=f.root.did
        )
        assert f.check(junk, trusted_root=f.root.did)[0] is False


def test_the_fleet_check_uses_the_action_once_under_the_shared_name():
    f = _Fleet()
    credentials = f.chain()

    def once():
        return fleet.verify_delegated_chain(
            credentials, allow_did_resolution=False, trusted_root=f.root.did
        )

    assert once().ok
    again = once()
    assert not again.ok and again.code == "nonce_replay"


@pytest.mark.parametrize("credentials", ["good", None])
def test_the_fleet_check_refuses_both_names(credentials):
    f = _Fleet()
    for new, old in ((f.root.did, {f.root.did: f.key}), ([], {}), ({}, {})):
        with pytest.raises(TypeError) as refused:
            fleet.verify_delegated_chain(
                f.chain() if credentials == "good" else credentials,
                trusted_root=new,
                trusted_roots=old,
            )
        assert str(refused.value) == BOTH_TRUSTED_ROOTS


@pytest.mark.parametrize("bad", [5, [5], {5}])
def test_the_fleet_check_raises_for_a_root_that_is_not_text(bad):
    f = _Fleet()
    with pytest.raises(TypeError):
        fleet.verify_delegated_chain(f.chain(), trusted_root=bad)


def test_the_fleet_check_answers_for_text_that_is_not_a_did():
    # Text that is not a DID at all gets the same answer as a did:web with no
    # key, as in .NET and Swift: refused, with nothing read or fetched.
    f = _Fleet()
    needs_key = (False, fleet.TRUSTED_ROOT_NEEDS_KEY, None)
    for bad in (
        "",
        "did:key:",
        "DID:KEY:" + f.key,
        " " + f.root.did,
        f.root.did + " ",
        [f.root.did, ""],
        ["did:key:"],
        # Keys of small order: all zero, and 01 00..00.
        "did:key:z6MkeTG3bFFSLYVU7VqhgZxqr6YzpaGrQtFMh1uvqGy1vDnP",
        [f.root.did, "did:key:z6MkeXATEjyXENzBXBxgC5EHk2JE5aqd7qMGGtDpLUH1e2Sj"],
    ):
        assert fleet._roots_by_did(bad) is None
        for credentials in (f.chain(), None, []):
            assert f.check(credentials, trusted_root=bad) == needs_key


def test_a_fleet_root_that_is_not_text_a_list_or_a_map_is_an_error():
    # As in TypeScript: the same TypeError, before the chain is read.
    f = _Fleet()
    text = "trusted_roots must be a {did: key} map or a list of DIDs"
    for bad in (5, 5.5, True, False, lambda: f.root.did):
        for credentials in (f.chain(), []):
            with pytest.raises(TypeError, match=re.escape(text)):
                f.check(credentials, trusted_root=bad)
    with pytest.raises(TypeError):
        f.check(trusted_root=[5])
    with pytest.raises(TypeError, match="keys must be DIDs"):
        f.check(trusted_root={5: f.key})
    # The earlier name takes the map as before: a key that is no DID is no root.
    assert f.check(trusted_roots={5: f.key})[0] is False


def test_a_fleet_root_in_a_set_is_a_list_as_in_typescript():
    f = _Fleet()
    good = f.check(trusted_root={f.root.did: f.key})
    assert good == (True, None, None)
    assert f.check(trusted_root={f.root.did}) == good
    assert f.check(trusted_root=frozenset([f.root.did])) == good
    assert f.check(trusted_root=(did for did in [f.root.did])) == good
    assert f.check(trusted_root={f.other.did})[0] is False
    needs_key = (False, fleet.TRUSTED_ROOT_NEEDS_KEY, None)
    assert f.check(trusted_root={"did:web:yourcompany.com"}) == needs_key


def test_a_fleet_root_named_by_did_reads_its_key_from_the_did():
    f = _Fleet()
    # A did:key gives its own key, the same key the signer publishes.
    assert fleet._roots_by_did(f.root.did) == {f.root.did: f.key}
    assert fleet._roots_by_did([f.root.did, f.other.did]) == {
        f.root.did: f.key,
        f.other.did: f.other.get_public_key_multikey(),
    }
    # Any other DID named alone, or a did:key whose key does not read back,
    # gives no map: the check refuses it.
    assert fleet._roots_by_did("yourcompany.com") is None
    assert fleet._roots_by_did([f.root.did, "did:web:yourcompany.com"]) is None
    for broken in ("did:key:zzzz", "did:key:z6Mk", "did:key:" + f.key[:-2]):
        assert fleet._roots_by_did(broken) is None
        assert f.check(trusted_root=broken) == (False, fleet.TRUSTED_ROOT_NEEDS_KEY, None)
    given = {f.root.did: f.key}
    assert fleet._roots_by_did(given) is given
    # A did:web root named without a key is refused: give its key in the map.
    web, _jwk = _web_signer("root.example")
    grant = fleet.enroll_device(
        web, device_did=f.device.did, action="read", target="reports-api", resource="reports"
    )
    action = f.device.sign(intent=INTENT, parent_credential=grant)
    needs_key = (False, fleet.TRUSTED_ROOT_NEEDS_KEY, None)
    assert f.check([grant, action], trusted_root="root.example") == needs_key
    assert f.check([grant, action], trusted_root={web.did: _jwk})[0] is True


@pytest.mark.parametrize("online", [False, True])
def test_a_fleet_root_that_is_not_a_did_key_needs_its_key(online):
    f = _Fleet()
    web, jwk = _web_signer("root.example")
    grant = fleet.enroll_device(
        web, device_did=f.device.did, action="read", target="reports-api", resource="reports"
    )
    chain = [grant, f.device.sign(intent=INTENT, parent_credential=grant)]
    # Online too, the root's DID document is never asked for: the refusal
    # comes before any credential is read, so even no chain gets it.
    for form in ("root.example", web.did, [web.did], [f.root.did, web.did]):
        for credentials in (chain, None, []):
            result = fleet.verify_delegated_chain(
                credentials, allow_did_resolution=online, trusted_root=form, replay_store=False
            )
            assert (result.ok, result.code, result.reason) == (
                False,
                None,
                fleet.TRUSTED_ROOT_NEEDS_KEY,
            )
    # The same text as the other SDKs.
    assert fleet.TRUSTED_ROOT_NEEDS_KEY == (
        "a trusted root given without its key must be an Ed25519 did:key: "
        "give its key too, a fleet root is always a key you hold"
    )
    # With its key the same chain passes, and a did:key root by DID alone too.
    assert fleet.verify_delegated_chain(
        chain, allow_did_resolution=online, trusted_root={web.did: jwk}, replay_store=False
    ).ok
    assert f.check(trusted_root=f.root.did)[0] is True


def test_a_post_quantum_root_grant_gets_one_answer_by_did_or_by_map():
    # The root signs its grant with Ed25519 and ML-DSA-44. The fleet check
    # pins the root's Ed25519 key and takes no ML-DSA-44 key, so it refuses
    # the grant. Named by its DID alone, the root's key is read from the DID
    # and pinned the same way, so every form gives the same answer.
    f = _Fleet()
    grant = f.root.sign_post_quantum(
        {
            "action": "read",
            "target": "reports-api",
            "resource": "reports",
            "delegatee": f.device.did,
        }
    )
    assert len(grant["proof"]) == 2
    action = f.device.sign(intent=INTENT, parent_credential=grant)
    expected = (False, "credential 0 needs an ML-DSA-44 key")
    by_map = {f.root.did: f.key}
    for form in (
        {"trusted_root": f.root.did},
        {"trusted_root": [f.root.did]},
        {"trusted_root": by_map},
        {"trusted_roots": by_map},
    ):
        assert f.check([grant, action], **form)[:2] == expected


def test_a_fleet_map_keeps_its_keys_beside_a_root_named_by_did():
    f = _Fleet()
    web, web_jwk = _web_signer("root.example")
    _other, other_jwk = _web_signer("root.example")  # another key, the same DID
    grant = fleet.enroll_device(
        web, device_did=f.device.did, action="read", target="reports-api", resource="reports"
    )

    def chain():
        return [grant, f.device.sign(intent=INTENT, parent_credential=grant)]

    # One root with its key, and one named by its DID alone. The key given
    # is still the one the did:web root is checked with, offline.
    mixed = {web.did: web_jwk, f.root.did: fleet.KEY_FROM_DID}
    assert f.check(chain(), trusted_root=mixed) == (True, None, None)
    assert f.check(chain(), trusted_roots=mixed) == (True, None, None)
    # A map is used as it is, under both names, the same as before the shared
    # name came: the did:key root's own chain, whose action carries its chain,
    # gets the same answer either way. Named by its DID alone it passes.
    assert f.check(trusted_root=mixed) == f.check(trusted_roots=mixed)
    assert f.check(trusted_root=mixed)[0] is False
    assert f.check(trusted_root=f.root.did) == (True, None, None)
    assert f.check(trusted_root=[f.root.did, f.other.did]) == (True, None, None)
    # The wrong key for the did:web root is refused, under both names.
    wrong = {web.did: other_jwk, f.root.did: fleet.KEY_FROM_DID}
    assert f.check(chain(), trusted_root=wrong) == f.check(chain(), trusted_roots=wrong)
    assert f.check(chain(), trusted_root=wrong)[0] is False
    # The action's own chain is checked too: a grant inside it that another
    # key signed is refused, whatever the list in front of it says.
    forged = chain()
    forged[1] = copy.deepcopy(forged[1])
    link = forged[1]["credentialSubject"]["delegationChain"][0]
    link["parentCredential"]["proof"] = _other_proof(web.did, f.device.did)
    assert f.check(forged, trusted_root=mixed)[0] is False


def _other_proof(root_did: str, device_did: str) -> dict:
    """A proof over the same grant fields, made by a key that is not the root's."""
    keys = generate_identity("root.example")
    imposter = Signer(private_key=keys.private_key_jwk, did=root_did)
    return imposter.sign(
        intent={
            "action": "read",
            "target": "reports-api",
            "resource": "reports",
            "delegatee": device_did,
        }
    )["proof"]


# ---------------------------------------------------------------------------
# Row 3: keys you already hold, in the identity chain check
# ---------------------------------------------------------------------------


class _Identity:
    def __init__(self) -> None:
        self.root, self.root_jwk = _web_signer("root.example")
        self.issuer, self.issuer_jwk = _web_signer("issuer.example")
        self.agent = _signer()
        self.recognition = root_of_trust.build_recognized_issuer(
            self.root, issuer_did=self.issuer.did
        )
        self.identity = root_of_trust.build_agent_identity_credential(
            self.issuer, subject_did=self.agent.did, attributes={"owner": "Acme"}
        )
        self.keys = {self.root.did: self.root_jwk, self.issuer.did: self.issuer_jwk}

    def check(self, identity=None, trusted_root=None, **keys):
        result = root_of_trust.verify_identity_chain(
            self.identity if identity is None else identity,
            self.recognition,
            trusted_root=self.root.did if trusted_root is None else trusted_root,
            **keys,
        )
        return result.ok, result.reason


def test_the_identity_chain_gives_the_same_answer_under_both_names():
    i = _Identity()
    # trusted_root (the one root) and the key map are given together, under
    # either name of the map.
    assert i.check(trusted_roots=i.keys) == (True, None)
    assert i.check(pinned_keys=i.keys) == (True, None)
    # No keys held: these did:web keys are not known offline.
    no_keys = i.check()
    assert no_keys[0] is False
    assert i.check(pinned_keys={}) == i.check(trusted_roots={}) == no_keys
    # The wrong key for the root.
    _other, other_jwk = _web_signer("root.example")
    wrong = {i.root.did: other_jwk, i.issuer.did: i.issuer_jwk}
    assert i.check(pinned_keys=wrong) == i.check(trusted_roots=wrong)
    assert i.check(pinned_keys=wrong)[0] is False
    # A tampered identity.
    tampered = copy.deepcopy(i.identity)
    tampered["credentialSubject"]["identity"]["owner"] = "Someone else"
    assert i.check(tampered, pinned_keys=i.keys) == i.check(tampered, trusted_roots=i.keys)
    assert i.check(tampered, pinned_keys=i.keys)[0] is False
    # Holding a key does not make its DID the root you trust.
    assert i.check(trusted_root="did:web:other.example", pinned_keys=i.keys) == i.check(
        trusted_root="did:web:other.example", trusted_roots=i.keys
    )
    assert i.check(trusted_root="did:web:other.example", pinned_keys=i.keys)[0] is False
    assert i.check(trusted_root=i.issuer.did, pinned_keys=i.keys)[0] is False


def test_the_identity_chain_refuses_the_key_map_under_both_names():
    i = _Identity()
    for new, old in ((i.keys, i.keys), ({}, {})):
        with pytest.raises(TypeError) as refused:
            root_of_trust.verify_identity_chain(
                i.identity,
                i.recognition,
                trusted_root=i.root.did,
                pinned_keys=new,
                trusted_roots=old,
            )
        assert str(refused.value) == "give this once, as pinned_keys or trusted_roots, not both"
    # Before anything is read: junk credentials, the same refusal.
    with pytest.raises(TypeError):
        root_of_trust.verify_identity_chain(
            "junk", None, trusted_root=i.root.did, pinned_keys={}, trusted_roots={}
        )


def test_an_identity_bundle_takes_the_keys_under_both_names():
    i = _Identity()
    bundle = root_of_trust.build_identity_bundle(identity=i.identity, recognition=i.recognition)

    def check(**keys):
        result = root_of_trust.verify_bundle(bundle, trusted_root=i.root.did, **keys)
        return result.ok, result.reason

    assert check(pinned_keys=i.keys) == check(trusted_roots=i.keys) == (True, None)
    assert check(pinned_keys={}) == check(trusted_roots={}) == check()
    assert check()[0] is False
    for given in (bundle, "junk"):
        with pytest.raises(TypeError, match="as pinned_keys or trusted_roots, not both"):
            root_of_trust.verify_bundle(
                given, trusted_root=i.root.did, pinned_keys=i.keys, trusted_roots=i.keys
            )


def test_an_action_is_checked_the_same_with_the_keys_under_both_names():
    i = _Identity()
    with_agent = dict(i.keys)
    with_agent[i.agent.did] = i.agent.get_public_key_jwk()

    def check(action, **keys):
        result = root_of_trust.verify_identity_chain(
            i.identity,
            i.recognition,
            trusted_root=i.root.did,
            action_credential=action,
            replay_store=False,
            **keys,
        )
        return result.ok, result.reason

    def action():
        return i.agent.sign(intent=INTENT)

    # The agent's key is in the map: its action is accepted.
    assert check(action(), pinned_keys=with_agent) == (True, None)
    assert check(action(), trusted_roots=with_agent) == (True, None)
    # A map that does not hold the agent: the same answer under both names.
    assert check(action(), pinned_keys=i.keys) == check(action(), trusted_roots=i.keys)
    # An action someone else signed is refused under both names.
    forged = _signer().sign(intent=INTENT)
    assert check(forged, pinned_keys=with_agent) == check(forged, trusted_roots=with_agent)
    assert check(forged, pinned_keys=with_agent)[0] is False
    # A tampered action is refused under both names.
    tampered = copy.deepcopy(action())
    tampered["credentialSubject"]["intent"]["resource"] = "reports/q4"
    assert check(tampered, pinned_keys=with_agent) == check(tampered, trusted_roots=with_agent)
    assert check(tampered, pinned_keys=with_agent)[0] is False


def test_an_action_is_used_once_with_pinned_keys():
    i = _Identity()
    keys = dict(i.keys)
    keys[i.agent.did] = i.agent.get_public_key_jwk()

    def once(action):
        return root_of_trust.verify_identity_chain(
            i.identity,
            i.recognition,
            trusted_root=i.root.did,
            action_credential=action,
            pinned_keys=keys,
        )

    action = i.agent.sign(intent=INTENT)
    assert once(action).ok
    again = once(action)
    assert not again.ok and again.reason == "this credential was already used"


# ---------------------------------------------------------------------------
# Rows 4 and 5: the agent identity credential, and what verify returns
# ---------------------------------------------------------------------------


def test_the_agent_identity_credential_has_one_builder_under_two_names():
    assert root_of_trust.build_agent_identity_credential is root_of_trust.build_agent_identity
    assert "build_agent_identity_credential" in root_of_trust.__all__
    issuer, agent = _signer(), _signer()
    credential = root_of_trust.build_agent_identity_credential(
        issuer, subject_did=agent.did, attributes={"owner": "Acme"}
    )
    assert credential["type"] == ["VerifiableCredential", "AgentIdentityCredential"]
    # One signature: Ed25519.
    assert _suites(credential) == [ED]


def test_vouch_exports_the_passport_verify_returns():
    from vouch import verifier

    assert vouch.CredentialPassport is verifier.CredentialPassport
    assert "CredentialPassport" in vouch.__all__ and "Passport" in vouch.__all__
    agent = AgentIdentity(persist=False)
    ok, passport = vouch.verify(agent.sign(INTENT), agent.public_key_jwk)
    assert ok and isinstance(passport, vouch.CredentialPassport)
    assert not isinstance(passport, vouch.Passport)


# ---------------------------------------------------------------------------
# Rows 6, 7 and 8: the post-quantum signatures, by name
# ---------------------------------------------------------------------------


def test_sign_makes_one_signature_whatever_keys_are_held():
    assert _suites(_signer().sign(INTENT)) == [ED]
    held = _signer(slh=True)
    held._ensure_mldsa44_keypair()
    assert _suites(held.sign(INTENT)) == [ED]


def test_sign_post_quantum_and_sign_hybrid_are_one_function():
    assert Signer.sign_post_quantum is Signer.sign_hybrid
    assert Signer.attach_proof_set is Signer.attach_hybrid_proof
    # Signing a finished credential with one signature stays build_proof.
    assert not hasattr(Signer, "attach_proof")


@pytest.mark.parametrize("call", ["sign_post_quantum", "sign_hybrid"])
def test_sign_post_quantum_makes_a_proof_set(call):
    # Without an SLH-DSA key: Ed25519 and ML-DSA-44.
    assert _suites(getattr(_signer(), call)(INTENT)) == [ED, ML]
    # With one: all three.
    assert _suites(getattr(_signer(slh=True), call)(INTENT)) == [ED, ML, SLH]


@pytest.mark.parametrize("option", ["post_quantum_suites", "suites"])
def test_the_suites_option_picks_the_signatures_under_both_names(option):
    held, plain = _signer(slh=True), _signer()
    assert _suites(held.sign_post_quantum(INTENT, **{option: [SLH]})) == [ED, SLH]
    assert _suites(held.sign_post_quantum(INTENT, **{option: [ML]})) == [ED, ML]
    assert _suites(held.sign_post_quantum(INTENT, **{option: [SLH, ML]})) == [ED, ML, SLH]
    assert _suites(plain.sign_post_quantum(INTENT, **{option: (ML,)})) == [ED, ML]
    # An empty list, a repeat, a name that is no post-quantum suite, plain
    # text, and SLH-DSA without the key: refused.
    for bad in ([], [ML, ML], [ED], ["nope"], ML):
        with pytest.raises(ValueError):
            held.sign_post_quantum(INTENT, **{option: bad})
    with pytest.raises(ValueError, match="holds no SLH-DSA-SHA2-128s key"):
        plain.sign_post_quantum(INTENT, **{option: [SLH]})


def test_the_suites_option_refuses_the_same_under_both_names():
    held = _signer(slh=True)
    for bad in ([], [ML, ML], [ED], ML):
        with pytest.raises(ValueError) as old:
            held.sign_hybrid(INTENT, suites=bad)
        with pytest.raises(ValueError) as new:
            held.sign_post_quantum(INTENT, post_quantum_suites=bad)
        assert str(old.value) == str(new.value)
    for new_value, old_value in (([ML], [ML]), ([], []), ([SLH], [ML])):
        with pytest.raises(TypeError) as refused:
            held.sign_post_quantum(INTENT, post_quantum_suites=new_value, suites=old_value)
        assert str(refused.value) == "give this once, as post_quantum_suites or suites, not both"
    # Refused before anything else is read: an intent that could not be signed.
    with pytest.raises(TypeError):
        held.sign_post_quantum({}, post_quantum_suites=[ML], suites=[ML])


@pytest.mark.parametrize("call", ["attach_proof_set", "attach_hybrid_proof"])
def test_attach_proof_set_makes_the_same_signatures(call):
    plain, held = _signer(), _signer(slh=True)
    for signer, expected in ((plain, [ED, ML]), (held, [ED, ML, SLH])):
        unsigned = {k: v for k, v in signer.sign(INTENT).items() if k != "proof"}
        signed = getattr(signer, call)(unsigned)
        assert _suites(signed) == expected
        # An earlier proof is replaced.
        assert _suites(getattr(signer, call)(signed)) == expected
    unsigned = {k: v for k, v in held.sign(INTENT).items() if k != "proof"}
    assert _suites(getattr(held, call)(unsigned, suites=[SLH])) == [ED, SLH]
    with pytest.raises(ValueError):
        getattr(held, call)(unsigned, suites=[])


def test_a_proof_set_verifies_only_with_every_key_and_untampered():
    held = _signer(slh=True)
    credential = held.sign_post_quantum(INTENT)
    keys = {
        "mldsa44_public_key": held.public_key_mldsa44(),
        "slhdsa128_public_key": held.public_key_slhdsa128(),
    }
    ed = held.get_public_key_multikey()
    assert vouch.verify(credential, ed, **keys, **OFFLINE).valid
    # The wrong SLH-DSA key.
    wrong = dict(keys, slhdsa128_public_key=_signer(slh=True).public_key_slhdsa128())
    assert not vouch.verify(credential, ed, **wrong, **OFFLINE).valid
    # A changed intent.
    tampered = copy.deepcopy(credential)
    tampered["credentialSubject"]["intent"]["resource"] = "reports/q4"
    assert not vouch.verify(tampered, ed, **keys, **OFFLINE).valid
    # A proof taken away: the key given makes that signature required.
    for missing in (ML, SLH):
        cut = copy.deepcopy(credential)
        cut["proof"] = [p for p in cut["proof"] if p["cryptosuite"] != missing]
        assert not vouch.verify(cut, ed, **keys, **OFFLINE).valid
    # Ed25519 with SLH-DSA alone is a post-quantum credential too.
    only_slh = held.sign_post_quantum(INTENT, post_quantum_suites=[SLH])
    assert vouch.verify(
        only_slh,
        ed,
        slhdsa128_public_key=keys["slhdsa128_public_key"],
        require_post_quantum=True,
        **OFFLINE,
    ).valid
    # One signature alone does not meet require_post_quantum.
    assert not vouch.verify(held.sign(INTENT), ed, require_post_quantum=True, **OFFLINE).valid


# ---------------------------------------------------------------------------
# Row 9: ask a helper for post-quantum signatures
# ---------------------------------------------------------------------------


def _client(**kwargs):
    from vouch.servers.sidecar.client import SidecarClient

    # A token is given, so no saved token is looked for.
    return SidecarClient("http://127.0.0.1:9", token="", **kwargs)


def test_the_sidecar_client_asks_for_post_quantum_under_both_names():
    client = _client()
    asked = []
    client._call = lambda method, path, body=None: asked.append((method, path)) or {}
    client.sign(INTENT)
    client.sign(INTENT, hybrid=False)
    client.sign(INTENT, post_quantum=False)
    client.sign(INTENT, hybrid=True)
    client.sign(INTENT, post_quantum=True)
    client.sign(INTENT, hybrid=False, post_quantum=True)
    assert [path for _method, path in asked] == [
        "/sign",
        "/sign",
        "/sign",
        "/sign/hybrid",
        "/sign/hybrid",
        "/sign/hybrid",
    ]
    # The earlier switch set, and the shared one given too: refused, and
    # nothing is sent.
    for given in (True, False):
        with pytest.raises(TypeError) as refused:
            client.sign(INTENT, hybrid=True, post_quantum=given)
        assert str(refused.value) == "give this once, as post_quantum or hybrid, not both"
    assert len(asked) == 6
    # Any earlier value that reads as true asks for it, the same in TypeScript.
    client.sign(INTENT, hybrid=1)
    client.sign(INTENT, hybrid="true")
    client.sign(INTENT, hybrid=0)
    assert [path for _method, path in asked[6:]] == ["/sign/hybrid", "/sign/hybrid", "/sign"]
    with pytest.raises(TypeError):
        client.sign(INTENT, hybrid=1, post_quantum=True)
    assert len(asked) == 9


def _helpers(tmp_path):
    from vouch.integrations.a2a import VOUCH_CARD_FIELD, sign_agent_card
    from vouch.integrations.mlflow import sign_model
    from vouch.integrations.safetensors import sign_safetensors

    card = {"name": "helper", "url": "https://agent.example/a2a", "version": "1"}
    model = tmp_path / "model.bin"
    model.write_bytes(b"weights")
    tensors = tmp_path / "model.safetensors"
    _make_safetensors(str(tensors))
    return {
        "sign_agent_card": lambda signer, **kw: sign_agent_card(signer, card, **kw)[
            VOUCH_CARD_FIELD
        ],
        "sign_model": lambda signer, **kw: sign_model(signer, str(model), **kw),
        "sign_safetensors": lambda signer, **kw: sign_safetensors(signer, str(tensors), **kw),
    }


@pytest.mark.parametrize("name", ["sign_agent_card", "sign_model", "sign_safetensors"])
def test_a_helper_signs_post_quantum_under_both_names(tmp_path, name):
    sign = _helpers(tmp_path)[name]
    plain, held = _signer(), _signer(slh=True)
    # Left out, or False: one signature.
    for kwargs in ({}, {"hybrid": False}, {"post_quantum": False}):
        assert _suites(sign(held, **kwargs)) == [ED]
    # Asked for, under either name: a proof set. SLH-DSA is in it when the
    # signer holds that key.
    for kwargs in ({"hybrid": True}, {"post_quantum": True}):
        assert _suites(sign(plain, **kwargs)) == [ED, ML]
        assert _suites(sign(held, **kwargs)) == [ED, ML, SLH]
    assert _suites(sign(held, hybrid=False, post_quantum=True)) == [ED, ML, SLH]
    for given in (True, False):
        with pytest.raises(TypeError) as refused:
            sign(held, hybrid=True, post_quantum=given)
        assert str(refused.value) == "give this once, as post_quantum or hybrid, not both"


def test_a_helper_refuses_both_names_before_it_reads_the_file(tmp_path):
    from vouch.integrations.mlflow import sign_model
    from vouch.integrations.safetensors import sign_safetensors

    missing = str(tmp_path / "no-such-file")
    with pytest.raises(TypeError):
        sign_model(_signer(), missing, hybrid=True, post_quantum=True)
    with pytest.raises(TypeError):
        sign_safetensors(_signer(), missing, hybrid=True, post_quantum=True)


# ---------------------------------------------------------------------------
# Row 11: the grant you sign under
# ---------------------------------------------------------------------------


class _Grant:
    def __init__(self) -> None:
        self.root, self.agent, self.end = _signer(), _signer(), _signer()
        self.grant = vouch.delegate(
            action="read",
            target="reports-api",
            resource="reports",
            to=self.agent.did,
            signer=self.root,
        )

    def accepted(self, credential) -> bool:
        return vouch.verify(credential, trusted_root=self.root.did, **OFFLINE).valid


def _links(credential) -> list:
    return [link["parentProofValue"] for link in credential["credentialSubject"]["delegationChain"]]


@pytest.mark.parametrize("option", ["parent_credential", "parent"])
def test_sign_intent_signs_under_the_grant(option):
    g = _Grant()
    credential = vouch.sign_intent(
        "read",
        target="reports-api",
        resource="reports/q3",
        signer=g.agent,
        publish=False,
        **{option: g.grant},
    )
    assert _links(credential) == [g.grant["proof"]["proofValue"][:64]]
    assert _suites(credential) == [ED]
    assert g.accepted(credential)
    # A grant chain, root first, works the same.
    listed = vouch.sign_intent(
        "read",
        target="reports-api",
        resource="reports/q3",
        signer=g.agent,
        publish=False,
        **{option: [g.grant]},
    )
    assert _links(listed) == _links(credential)
    # Outside the grant: refused.
    with pytest.raises(ValueError):
        vouch.sign_intent(
            "delete",
            target="reports-api",
            resource="reports/q3",
            signer=g.agent,
            publish=False,
            **{option: g.grant},
        )
    # A grant made out to someone else: refused.
    with pytest.raises(ValueError):
        vouch.sign_intent(
            "read",
            target="reports-api",
            resource="reports/q3",
            signer=g.end,
            publish=False,
            **{option: g.grant},
        )


def test_sign_intent_refuses_the_same_under_both_names():
    g = _Grant()

    def refusal(option, signer, action="read"):
        with pytest.raises(ValueError) as refused:
            vouch.sign_intent(
                action,
                target="reports-api",
                resource="reports/q3",
                signer=signer,
                publish=False,
                **{option: g.grant},
            )
        return str(refused.value)

    assert refusal("parent", g.agent, "delete") == refusal("parent_credential", g.agent, "delete")
    assert refusal("parent", g.end) == refusal("parent_credential", g.end)
    tampered = copy.deepcopy(g.grant)
    tampered["credentialSubject"]["intent"]["resource"] = "everything"
    for option in ("parent", "parent_credential"):
        with pytest.raises(ValueError):
            vouch.sign_intent(
                "read",
                target="reports-api",
                resource="everything/else",
                signer=g.agent,
                publish=False,
                **{option: tampered},
            )
    with pytest.raises(TypeError) as both:
        vouch.sign_intent("read", signer=g.agent, parent=g.grant, parent_credential=g.grant)
    assert str(both.value) == "give this once, as parent_credential or parent, not both"


def test_sign_intent_with_post_quantum_makes_a_proof_set():
    plain, held = _signer(), _signer(slh=True)
    for signer, expected in ((plain, [ED, ML]), (held, [ED, ML, SLH])):
        made = vouch.sign_intent("read", signer=signer, publish=False, post_quantum=True)
        assert _suites(made) == expected
        assert _suites(vouch.sign_intent("read", signer=signer, publish=False)) == [ED]


@pytest.mark.parametrize("option", ["parent_credential", "parent"])
def test_signed_signs_each_call_under_the_grant(option):
    g = _Grant()
    seen = []

    @vouch.signed(
        action="read",
        target="reports-api",
        resource="reports/{name}",
        signer=g.agent,
        on_signed=seen.append,
        **{option: g.grant},
    )
    def read_report(name: str) -> str:
        return f"contents of {name}"

    assert read_report("q3") == "contents of q3"
    assert _links(seen[0]) == [g.grant["proof"]["proofValue"][:64]]
    assert _suites(seen[0]) == [ED]
    assert g.accepted(seen[0])

    ran = []

    @vouch.signed(
        action="delete",
        target="reports-api",
        resource="reports/{name}",
        signer=g.agent,
        **{option: g.grant},
    )
    def delete_report(name: str) -> None:
        ran.append(name)

    from vouch.autosign import SigningRefusedError

    with pytest.raises(SigningRefusedError):
        delete_report("q3")
    assert ran == []  # a call outside the grant does not run


@pytest.mark.parametrize("option", ["parent_credential", "parent"])
def test_sign_tools_signs_each_tool_under_the_grant(option):
    g = _Grant()
    seen = []

    def read_report(name: str) -> str:
        return f"contents of {name}"

    (tool,) = vouch.sign_tools(
        [read_report],
        signer=g.agent,
        action="read",
        target="reports-api",
        resource="reports/{name}",
        on_signed=seen.append,
        **{option: g.grant},
    )
    assert tool("q3") == "contents of q3"
    assert _links(seen[0]) == [g.grant["proof"]["proofValue"][:64]]
    assert g.accepted(seen[0])


def test_signed_and_sign_tools_refuse_both_names():
    g = _Grant()
    text = "give this once, as parent_credential or parent, not both"

    def tool() -> None:
        raise AssertionError("never wrapped")

    with pytest.raises(TypeError) as refused:
        vouch.signed(tool, signer=g.agent, parent=g.grant, parent_credential=g.grant)
    assert str(refused.value) == text
    with pytest.raises(TypeError) as refused:
        vouch.signed(signer=g.agent, parent=g.grant, parent_credential=g.grant)
    assert str(refused.value) == text
    with pytest.raises(TypeError) as refused:
        vouch.sign_tools([tool], signer=g.agent, parent=g.grant, parent_credential=g.grant)
    assert str(refused.value) == text
    # Before the tools are looked at: something that is no tool at all.
    with pytest.raises(TypeError) as refused:
        vouch.sign_tools([5], parent=g.grant, parent_credential=g.grant)
    assert str(refused.value) == text


@pytest.mark.parametrize("option", ["parent_credential", "parent"])
def test_delegate_passes_a_grant_on_under_both_names(option):
    g = _Grant()
    sub = vouch.delegate(
        action="read",
        target="reports-api",
        resource="reports/q3",
        to=g.end.did,
        signer=g.agent,
        **{option: g.grant},
    )
    assert sub["credentialSubject"]["parentGrantDigest"] == vouch.grant_digest(g.grant)
    assert _suites(sub) == [ED]
    # A wider sub-grant is refused.
    with pytest.raises(ValueError):
        vouch.delegate(
            action="read",
            target="reports-api",
            resource="everything",
            to=g.end.did,
            signer=g.agent,
            **{option: g.grant},
        )
    # A grant made out to someone else is refused.
    with pytest.raises(ValueError):
        vouch.delegate(
            action="read",
            target="reports-api",
            resource="reports/q3",
            to=g.agent.did,
            signer=g.end,
            **{option: g.grant},
        )


def test_delegate_refuses_both_names():
    g = _Grant()
    with pytest.raises(TypeError) as refused:
        vouch.delegate(
            action="read",
            target="reports-api",
            resource="reports/q3",
            to=g.end.did,
            signer=g.agent,
            parent=g.grant,
            parent_credential=g.grant,
        )
    assert str(refused.value) == "give this once, as parent_credential or parent, not both"


# ---------------------------------------------------------------------------
# Row 12: memory of used credentials
# ---------------------------------------------------------------------------


def test_the_replay_stores_have_one_class_under_two_names():
    from vouch import replay

    pairs = {
        "ReplayStore": "NonceTrackerInterface",
        "MemoryReplayStore": "MemoryNonceTracker",
        "RedisReplayStore": "RedisNonceTracker",
        "ReplayStoreError": "NonceStoreError",
        "ReplayStoreFullError": "NonceStoreFullError",
    }
    for shared, earlier in pairs.items():
        assert getattr(replay, shared) is getattr(replay, earlier)
        assert shared in replay.__all__ and earlier in replay.__all__
    assert issubclass(replay.MemoryReplayStore, replay.ReplayStore)
    assert issubclass(replay.ReplayStoreFullError, replay.ReplayStoreError)
    assert replay.DEFAULT_MAX_LIVE_ENTRIES == 1_000_000


def test_a_memory_replay_store_refuses_a_credential_shown_twice():
    from vouch.replay import MemoryReplayStore, ReplayStoreError

    agent = _signer()
    key = agent.get_public_key_multikey()
    store = MemoryReplayStore()
    credential = agent.sign(INTENT)
    assert vouch.verify(credential, key, replay_store=store).valid
    again = vouch.verify(credential, key, replay_store=store)
    assert not again.valid and again.code == "nonce_replay"
    # Another store has not seen it.
    assert vouch.verify(credential, key, replay_store=MemoryReplayStore()).valid

    class Broken(MemoryReplayStore):
        def check_and_mark_sync(self, key, expires_at, now=None):
            raise ReplayStoreError("the store is away")

    # A store that cannot answer refuses the credential.
    assert not vouch.verify(agent.sign(INTENT), key, replay_store=Broken()).valid


def test_a_full_memory_replay_store_refuses_under_the_shared_names():
    from vouch.replay import MemoryNonceTracker, MemoryReplayStore, ReplayStoreFullError

    assert inspect.signature(MemoryReplayStore) == inspect.signature(MemoryNonceTracker)
    agent = _signer()
    key = agent.get_public_key_multikey()
    store = MemoryReplayStore(max_size=1)
    assert vouch.verify(agent.sign(INTENT), key, replay_store=store).valid
    # Full of live entries: the next credential is refused.
    assert not vouch.verify(agent.sign(INTENT), key, replay_store=store).valid
    with pytest.raises(ReplayStoreFullError):
        store.check_and_mark_sync("another", 4102444800)


# ---------------------------------------------------------------------------
# Row 14: how long to wait for the sidecar
# ---------------------------------------------------------------------------


def test_the_sidecar_client_takes_its_wait_under_both_names():
    from vouch.servers.sidecar.client import SidecarClient

    assert _client().timeout == 10.0
    assert _client(timeout=3).timeout == 3
    assert _client(timeout_seconds=3).timeout == 3
    assert _client(timeout_seconds=0.5).timeout == 0.5
    # None under the earlier name keeps its meaning.
    assert _client(timeout=None).timeout is None
    # The earlier name keeps its place, third.
    assert SidecarClient("http://127.0.0.1:9", "", 7).timeout == 7
    for kwargs in (
        {"timeout": 3, "timeout_seconds": 3},
        {"timeout": 10.0, "timeout_seconds": 3},
        {"timeout": None, "timeout_seconds": 3},
    ):
        with pytest.raises(TypeError) as refused:
            _client(**kwargs)
        assert str(refused.value) == "give this once, as timeout_seconds or timeout, not both"
    with pytest.raises(TypeError):
        SidecarClient("http://127.0.0.1:9", "", 7, timeout_seconds=7)


def test_the_wait_reaches_the_request_under_both_names(monkeypatch):
    import urllib.request

    waited = []

    class Answer:
        def __enter__(self):
            return self

        def __exit__(self, *_):
            return False

        def read(self):
            return b"{}"

    def urlopen(request, timeout=None):
        waited.append(timeout)
        return Answer()

    monkeypatch.setattr(urllib.request, "urlopen", urlopen)
    _client(timeout=4).health()
    _client(timeout_seconds=4).health()
    _client().health()
    assert waited == [4, 4, 10.0]
