"""Flat delegation chains: grant digests, sub-grants that name their parent
grant, grant chains, and the binding rule the signer, the verifiers and the
fleet check share (vouch.delegation.grants).

Adversarial by default: spliced chains (one delegate holding grants from two
roots), truncated and padded chains, digests in other spellings, binding
fields of the wrong type, and hand-built chains the signer would refuse.
"""

from __future__ import annotations

import asyncio
import base64
import copy
import hashlib
import importlib.util
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

import vouch
from vouch import AgentIdentity, Signer, cli, generate_identity, grant_chain, grant_digest
from vouch.delegation.grants import GrantDigestError
from vouch.crypto import multikey
from vouch import credential as vc
from vouch.delegation.attenuation import encoded_size, json_nesting_exceeds
from vouch.identity.fleet import verify_delegated_chain
from vouch.delegation.grants import (
    NAMES_PARENT_GRANT,
    REASON_PARENT_MISMATCH,
    chain_binding_problem,
    presented_chain_problem,
)
from vouch.crypto.jcs import canonicalize
from vouch.signer import _parent_proof_binding_value
from vouch.verifier import MAX_CHAIN_BYTES, REASON_BUDGET, Verifier, verify_delegation_chain

ROOT = Path(__file__).resolve().parent.parent
CAL = "https://calendar.example.com/team"


def _gen():
    spec = importlib.util.spec_from_file_location(
        "gen_delegation_chain_vectors", ROOT / "scripts" / "gen_delegation_chain_vectors.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


GEN = _gen()
GEN_NOW = datetime(2026, 11, 10, 12, 0, 0, tzinfo=timezone.utc)


def _did_key_signer() -> Signer:
    kp = generate_identity()
    raw = base64.urlsafe_b64decode(json.loads(kp.public_key_jwk)["x"] + "==")
    return Signer(
        private_key=kp.private_key_jwk, did="did:key:" + multikey.encode_ed25519_public(raw)
    )


def _grant_intent(delegatee: str, **extra) -> dict:
    return dict(
        {"action": "read", "target": "calendar", "resource": CAL}, delegatee=delegatee, **extra
    )


def _read(**extra) -> dict:
    return dict({"action": "read", "target": "calendar", "resource": CAL}, **extra)


@pytest.fixture
def parties():
    return {n: _did_key_signer() for n in ("root", "root2", "a", "b", "c", "mallory")}


@pytest.fixture
def chain(parties):
    """root -> a -> b, through the signer: g2 names g1 by digest."""
    root, a, b = parties["root"], parties["a"], parties["b"]
    g1 = root.sign(intent=_grant_intent(a.did), valid_seconds=3600)
    g2 = a.sign(intent=_grant_intent(b.did), parent_credential=g1, valid_seconds=3600)
    return {"g1": g1, "g2": g2, "b_chain": grant_chain(g1, g2)}


def _verify_all(cred, holder: Signer, roots):
    """The reason code, after checking the sync and async full verifiers agree."""
    reason = verify_delegation_chain(cred, trusted_root=roots)
    ok = Verifier.verify(
        cred, public_key=holder.get_public_key_multikey(), trusted_root=roots, replay_store=False
    )

    async def run():
        return await Verifier.averify(
            cred,
            public_key=holder.get_public_key_multikey(),
            trusted_root=roots,
            allow_did_resolution=False,
            replay_store=False,
        )

    async_ok = asyncio.run(run())
    assert ok.valid is (reason is None)
    assert async_ok.valid is (reason is None)
    if reason == REASON_PARENT_MISMATCH:
        assert ok.reason == async_ok.reason == REASON_PARENT_MISMATCH
    return reason


# ---------------------------------------------------------------------------
# grant_digest
# ---------------------------------------------------------------------------


def test_digest_is_multibase_multihash_sha256_of_the_jcs_form(chain):
    g1 = chain["g1"]
    expected = (
        "u"
        + base64.urlsafe_b64encode(b"\x12\x20" + hashlib.sha256(canonicalize(g1)).digest())
        .rstrip(b"=")
        .decode()
    )
    assert grant_digest(g1) == expected
    assert len(expected) == 47 and "=" not in expected


def test_digest_ignores_key_order_and_covers_the_proof(chain):
    g1 = chain["g1"]
    reordered = json.loads(json.dumps(g1, sort_keys=True))
    assert grant_digest(reordered) == grant_digest(g1)
    edited = copy.deepcopy(g1)
    value = edited["proof"]["proofValue"]
    edited["proof"]["proofValue"] = value[:-1] + ("2" if value[-1] != "2" else "3")
    assert grant_digest(edited) != grant_digest(g1)


@pytest.mark.parametrize(
    "grant",
    [
        {"n": float("nan")},
        {"n": float("inf")},
        {"s": "\ud800"},  # a lone surrogate
        {"x": object()},
        ["not", "an", "object"],
        "a string",
    ],
    ids=["nan", "infinity", "lone_surrogate", "not_json", "list", "string"],
)
def test_digest_refuses_what_has_no_jcs_form(grant):
    with pytest.raises(GrantDigestError):
        grant_digest(grant)
    assert issubclass(GrantDigestError, ValueError)


def test_a_grant_without_a_jcs_form_is_malformed_in_the_binding_rule(chain):
    """Reached directly (the verifiers' size guard refuses such a chain first)."""
    links = chain_links_for(chain["b_chain"])
    links[0]["parentCredential"]["credentialSubject"]["extra"] = float("nan")
    assert chain_binding_problem(links) == "malformed_delegation"
    cred = {
        "credentialSubject": {"delegationChain": links},
    }
    # The full verifier never sees it as anything but malformed.
    assert verify_delegation_chain(cred, trusted_root=["did:key:z"]) == "malformed_delegation"


def chain_links_for(grants):
    from vouch.delegation.grants import chain_links

    return copy.deepcopy(chain_links(grants, _read()))


# ---------------------------------------------------------------------------
# What the signer writes
# ---------------------------------------------------------------------------


def test_a_sub_grant_is_bare_and_names_its_parent(parties, chain):
    g1, g2 = chain["g1"], chain["g2"]
    subject = g2["credentialSubject"]
    assert "delegationChain" not in subject
    assert subject["parentGrantDigest"] == grant_digest(g1)
    # A sub-grant of a sub-grant names its direct parent, not the root.
    g3 = parties["b"].sign(
        intent=_grant_intent(parties["c"].did), parent_credential=chain["b_chain"]
    )
    assert g3["credentialSubject"]["parentGrantDigest"] == grant_digest(g2)
    assert "delegationChain" not in g3["credentialSubject"]
    # A root grant carries neither binding.
    assert "parentGrantDigest" not in g1["credentialSubject"]
    assert "delegationChain" not in g1["credentialSubject"]


def test_a_credential_gets_one_link_per_grant_in_the_existing_shape(parties, chain):
    g1, g2 = chain["g1"], chain["g2"]
    leaf = parties["b"].sign(
        intent=_read(resource=CAL + "/events"), parent_credential=chain["b_chain"]
    )
    subject = leaf["credentialSubject"]
    assert "parentGrantDigest" not in subject
    links = subject["delegationChain"]
    assert [link["parentCredential"] for link in links] == [g1, g2]
    for link, grant, next_intent in zip(
        links, (g1, g2), (g2["credentialSubject"]["intent"], subject["intent"])
    ):
        assert set(link) == {
            "issuer",
            "subject",
            "intent",
            "validFrom",
            "validUntil",
            "parentProofValue",
            "parentCredential",
        }
        assert link["issuer"] == grant["issuer"]
        assert link["subject"] == grant["credentialSubject"]["intent"]["delegatee"]
        assert link["intent"] == next_intent
        assert link["validFrom"] == grant["validFrom"]
        assert link["validUntil"] == grant["validUntil"]
        assert link["parentProofValue"] == _parent_proof_binding_value(grant)[:64]
        # Grants are bare: nothing nests inside them.
        assert "delegationChain" not in link["parentCredential"]["credentialSubject"]
    assert _verify_all(leaf, parties["b"], [parties["root"].did]) is None


def _grant_chain_of(n: int):
    """n signers and a grant chain of n-1 grants through the signer."""
    signers = [_did_key_signer() for _ in range(n + 1)]
    grants = [signers[0].sign(intent=_grant_intent(signers[1].did), valid_seconds=3600)]
    for i in range(1, n):
        sub = signers[i].sign(intent=_grant_intent(signers[i + 1].did), parent_credential=grants)
        grants = grant_chain(grants, sub)
    leaf = signers[n].sign(intent=_read(), parent_credential=grants)
    return signers, grants, leaf


def _depth(value, depth=0):
    if isinstance(value, dict):
        return max([_depth(v, depth + 1) for v in value.values()] + [depth + 1])
    if isinstance(value, list):
        return max([_depth(v, depth + 1) for v in value] + [depth + 1])
    return depth


def test_size_grows_by_one_grant_per_hop_and_depth_stays_constant():
    sizes, depths = [], []
    for n in (2, 3, 6):
        _, _, leaf = _grant_chain_of(n)
        sizes.append(encoded_size(leaf["credentialSubject"]["delegationChain"]))
        depths.append(_depth(leaf))
    assert depths[0] == depths[1] == depths[2]
    per_hop = (sizes[2] - sizes[1]) / 3
    assert abs((sizes[1] - sizes[0]) - per_hop) < 64  # linear, not doubling


def test_200_flat_links_verify_and_stay_under_one_mib():
    leaf = GEN._generated("flat", 200)
    links = leaf["credentialSubject"]["delegationChain"]
    assert len(links) == 200
    assert encoded_size(links) < MAX_CHAIN_BYTES
    assert not json_nesting_exceeds(leaf)
    root = GEN._signer("gen-0").did
    assert verify_delegation_chain(leaf, now=GEN_NOW, trusted_root=[root]) is None
    issuer_key = leaf["issuer"].split("did:key:", 1)[1]
    outcome = Verifier.verify(
        leaf, public_key=issuer_key, now=GEN_NOW, trusted_root=[root], replay_store=False
    )
    assert outcome.valid, outcome.reason


def test_the_older_nested_form_crosses_the_guard_at_ten_links():
    root = GEN._signer("gen-0").did
    nine = GEN._generated("nested", 9)
    assert encoded_size(nine["credentialSubject"]["delegationChain"]) < MAX_CHAIN_BYTES
    assert verify_delegation_chain(nine, now=GEN_NOW, trusted_root=[root]) is None
    ten = GEN._generated("nested", 10)
    assert encoded_size(ten["credentialSubject"]["delegationChain"]) > MAX_CHAIN_BYTES
    assert verify_delegation_chain(ten, now=GEN_NOW, trusted_root=[root]) == REASON_BUDGET
    # The same ten hops in the flat form are a small fraction of the guard.
    flat_ten = GEN._generated("flat", 10)
    assert encoded_size(flat_ten["credentialSubject"]["delegationChain"]) < MAX_CHAIN_BYTES // 50


def test_signing_under_an_older_nested_grant_copies_its_chain_verbatim(parties):
    root, a, b, c = parties["root"], parties["a"], parties["b"], parties["c"]
    g1 = root.sign(intent=_grant_intent(a.did), valid_seconds=3600)
    nested = GEN._nested_chain(a, g1, _grant_intent(b.did))
    g2 = vc.build_vouch_credential(
        issuer_did=a.did, intent=_grant_intent(b.did), valid_seconds=3000, delegation_chain=nested
    )
    from vouch.crypto import data_integrity

    g2["proof"] = data_integrity.build_proof(g2, a._raw_priv, a.verification_method_id())
    # A credential under the older grant alone reads as before.
    leaf = b.sign(intent=_read(), parent_credential=g2)
    assert leaf["credentialSubject"]["delegationChain"][0] == nested[0]
    assert _verify_all(leaf, b, [root.did]) is None
    # A flat sub-grant under it, and a credential under the mixed chain.
    g3 = b.sign(intent=_grant_intent(c.did), parent_credential=g2)
    assert g3["credentialSubject"]["parentGrantDigest"] == grant_digest(g2)
    mixed = grant_chain(g2, g3)
    assert mixed == [g1, g2, g3]
    leaf = c.sign(intent=_read(), parent_credential=mixed)
    assert leaf["credentialSubject"]["delegationChain"][0] == nested[0]
    assert _verify_all(leaf, c, [root.did]) is None


# ---------------------------------------------------------------------------
# What the signer refuses
# ---------------------------------------------------------------------------


def test_a_sub_grant_alone_is_refused_with_the_whole_chain_asked_for(parties, chain):
    with pytest.raises(ValueError) as e:
        parties["b"].sign(intent=_read(), parent_credential=chain["g2"])
    assert str(e.value) == NAMES_PARENT_GRANT
    assert str(e.value) == (
        "this grant names a parent grant; pass the whole grant chain (a list, root first)"
    )


def test_the_signer_refuses_a_spliced_grant_chain(parties):
    """a holds grants from two roots; its sub-grant under root2 cannot be
    passed off under root's grant."""
    root, root2, a, b = parties["root"], parties["root2"], parties["a"], parties["b"]
    g1 = root.sign(intent=_grant_intent(a.did), valid_seconds=3600)
    g1_other = root2.sign(intent=_grant_intent(a.did), valid_seconds=3600)
    g2_other = a.sign(intent=_grant_intent(b.did), parent_credential=g1_other)
    with pytest.raises(ValueError, match="not bound to the grant before it"):
        b.sign(intent=_read(), parent_credential=[g1, g2_other])
    with pytest.raises(ValueError, match="not bound"):
        grant_chain(g1, g2_other)


def test_the_signer_refuses_chains_that_do_not_follow_on(parties, chain):
    root, a, b, mallory = parties["root"], parties["a"], parties["b"], parties["mallory"]
    g1, g2 = chain["g1"], chain["g2"]
    with pytest.raises(ValueError, match="names delegatee"):
        b.sign(intent=_read(), parent_credential=[g2, g1])
    with pytest.raises(ValueError, match="not this signer"):
        mallory.sign(intent=_read(), parent_credential=chain["b_chain"])
    with pytest.raises(ValueError, match="empty"):
        b.sign(intent=_read(), parent_credential=[])
    with pytest.raises(ValueError, match="must be an object"):
        b.sign(intent=_read(), parent_credential=[g1, "g2"])
    with pytest.raises(TypeError):
        b.sign(intent=_read(), parent_credential="g1")
    # A truncated chain: the sub-grant presented first.
    with pytest.raises(ValueError, match="grant 1 .* not bound"):
        b.sign(intent=_read(), parent_credential=[g2])
    unsigned = dict(g1)
    del unsigned["proof"]
    with pytest.raises(ValueError, match="not a signed credential"):
        b.sign(intent=_read(), parent_credential=[unsigned, g2])
    del root, a


def test_non_expansion_is_against_the_whole_chain(parties):
    """The root's cap binds two hops down even when a's grant says nothing."""
    root, a, b = parties["root"], parties["a"], parties["b"]
    g1 = root.sign(intent=_grant_intent(a.did, policy={"maxSpend": 50}), valid_seconds=3600)
    g2 = a.sign(intent=_grant_intent(b.did), parent_credential=g1)
    chain = grant_chain(g1, g2)
    assert b.sign(intent=_read(amount=40), parent_credential=chain)
    with pytest.raises(ValueError, match="spends 80, and the parent grant allows at most 50"):
        b.sign(intent=_read(amount=80), parent_credential=chain)
    with pytest.raises(ValueError, match="resource-narrowing"):
        b.sign(intent=_read(resource="https://calendar.example.com"), parent_credential=chain)
    with pytest.raises(ValueError, match="non-expansion.*action"):
        a.sign(intent=_grant_intent(b.did, action="delete"), parent_credential=g1)


def test_the_window_is_clamped_to_the_last_grant(parties):
    root, a, b = parties["root"], parties["a"], parties["b"]
    g1 = root.sign(intent=_grant_intent(a.did), valid_seconds=3600)
    g2 = a.sign(intent=_grant_intent(b.did), parent_credential=g1, valid_seconds=600)
    leaf = b.sign(intent=_read(), parent_credential=grant_chain(g1, g2), valid_seconds=86400)
    leaf_until = datetime.fromisoformat(leaf["validUntil"].replace("Z", "+00:00"))
    grant_until = datetime.fromisoformat(g2["validUntil"].replace("Z", "+00:00"))
    assert grant_until - timedelta(seconds=2) <= leaf_until <= grant_until
    expired_from = datetime.now(timezone.utc) - timedelta(days=1)
    old = root.sign(intent=_grant_intent(a.did), valid_from=expired_from, valid_seconds=60)
    with pytest.raises(ValueError, match="expired"):
        a.sign(intent=_grant_intent(b.did), parent_credential=old)


def test_grant_chain_checks_what_it_hands_on(parties, chain):
    root, a, b, c = parties["root"], parties["a"], parties["b"], parties["c"]
    g1, g2 = chain["g1"], chain["g2"]
    assert grant_chain(g1, g2) == [g1, g2]
    assert grant_chain([g1], g2) == [g1, g2]
    leaf = b.sign(intent=_read(), parent_credential=chain["b_chain"])
    with pytest.raises(ValueError, match="names no delegatee"):
        grant_chain(chain["b_chain"], leaf)
    stray = c.sign(intent=_grant_intent(a.did))
    with pytest.raises(ValueError, match="names delegatee"):
        grant_chain(chain["b_chain"], stray)
    with pytest.raises(ValueError, match=NAMES_PARENT_GRANT.split(";")[0]):
        grant_chain(g2, g2)
    del root


def test_build_vouch_credential_never_writes_both_bindings(chain):
    with pytest.raises(ValueError, match="never both"):
        vc.build_vouch_credential(
            issuer_did="did:key:z",
            intent=_grant_intent("did:key:y"),
            delegation_chain=[{"issuer": "x"}],
            parent_grant_digest=grant_digest(chain["g1"]),
        )
    with pytest.raises(ValueError, match="digest string"):
        vc.build_vouch_credential(
            issuer_did="did:key:z", intent=_grant_intent("did:key:y"), parent_grant_digest=""
        )


def test_agent_delegate_takes_a_parent(parties):
    root, a = AgentIdentity(persist=False), AgentIdentity(persist=False)
    b = parties["b"]
    g1 = root.delegate(action="read", target="calendar", resource=CAL, to=a.did, valid_seconds=900)
    g2 = a.delegate(
        action="read", target="calendar", resource=CAL + "/events", to=b.did, parent_credential=g1
    )
    assert g2["credentialSubject"]["parentGrantDigest"] == grant_digest(g1)
    leaf = b.sign(intent=_read(resource=CAL + "/events/1"), parent_credential=grant_chain(g1, g2))
    ok, passport = vouch.verify(leaf, trusted_root=[root.did], replay_store=False)
    assert ok, passport
    assert [link.issuer for link in passport.delegation_chain] == [root.did, a.did]
    # AgentIdentity.sign takes a grant chain as well.
    g3 = _agent_like(b).sign(
        intent=_grant_intent(parties["c"].did, resource=CAL + "/events"),
        parent_credential=grant_chain(g1, g2),
    )
    assert g3["credentialSubject"]["parentGrantDigest"] == grant_digest(g2)


def test_autosign_signs_under_a_grant_chain(parties, chain):
    """A tool wrapped with sign_tools(parent_credential=...) takes the grant chain it was
    handed, and fills target from the last grant. The resource is the call's
    own, never the grant's by default."""
    b = parties["b"]
    calls = []

    @vouch.signed(action="read", signer=b, parent_credential=chain["b_chain"], resource=CAL)
    def read_calendar(vouch_credential=None):
        calls.append(vouch_credential)

    read_calendar()
    cred = calls[0]
    assert cred is not None
    assert cred["credentialSubject"]["intent"]["resource"] == CAL
    assert len(cred["credentialSubject"]["delegationChain"]) == 2
    assert _verify_all(cred, b, [parties["root"].did]) is None
    direct = vouch.sign_intent(
        "read",
        target="calendar",
        resource=CAL,
        signer=b,
        parent_credential=chain["b_chain"],
        publish=False,
    )
    assert _verify_all(direct, b, [parties["root"].did]) is None


def _agent_like(signer: Signer):
    """An AgentIdentity around an existing Signer, for the AgentIdentity.sign path."""
    agent = AgentIdentity.__new__(AgentIdentity)
    agent._signer = signer
    return agent


# ---------------------------------------------------------------------------
# The binding rule at verification
# ---------------------------------------------------------------------------


def _forge(holder: Signer, links):
    """A credential by `holder` over a chain put together by hand."""
    return holder.sign(intent=_read(), delegation_chain=links)


def test_splicing_one_delegate_two_roots_is_refused(parties):
    """a holds a grant from root and one from root2. b's grant from a was made
    under root2's grant; b presents it under root's grant."""
    root, root2, a, b = parties["root"], parties["root2"], parties["a"], parties["b"]
    g1 = root.sign(intent=_grant_intent(a.did), valid_seconds=3600)
    g1_other = root2.sign(intent=_grant_intent(a.did), valid_seconds=3600)
    g2_other = a.sign(intent=_grant_intent(b.did), parent_credential=g1_other)
    honest = b.sign(intent=_read(), parent_credential=grant_chain(g1_other, g2_other))
    assert _verify_all(honest, b, [root2.did]) is None
    forged = _forge(b, chain_links_for([g1, g2_other]))
    # Every other check passes: continuity, the trusted start, each signature.
    assert _verify_all(forged, b, [root.did]) == REASON_PARENT_MISMATCH


def test_a_standalone_grant_cannot_be_slotted_in(parties):
    """Before flat chains, any grant to b from a could follow any grant to a."""
    root, a, b = parties["root"], parties["a"], parties["b"]
    g1 = root.sign(intent=_grant_intent(a.did), valid_seconds=3600)
    loose = a.sign(intent=_grant_intent(b.did), valid_seconds=600)
    links = chain_links_for([g1, loose])
    assert _verify_all(_forge(b, links), b, [root.did]) == REASON_PARENT_MISMATCH


def test_the_first_grant_must_be_a_root_grant(parties, chain):
    """Dropping the root grant and trusting a does not help."""
    a, b = parties["a"], parties["b"]
    links = chain_links_for(chain["b_chain"])[1:]
    assert _verify_all(_forge(b, links), b, [a.did]) == REASON_PARENT_MISMATCH


def _with_subject(signer: Signer, intent, **fields):
    """A grant by `signer` whose credentialSubject carries `fields` as given."""
    from vouch.crypto import data_integrity

    cred = vc.build_vouch_credential(issuer_did=signer.did, intent=intent, valid_seconds=600)
    cred["credentialSubject"].update(fields)
    cred["proof"] = data_integrity.build_proof(
        cred, signer._raw_priv, signer.verification_method_id()
    )
    return cred


@pytest.mark.parametrize(
    "fields, reason",
    [
        ({"parentGrantDigest": None}, "malformed_delegation"),
        ({"parentGrantDigest": 7}, "malformed_delegation"),
        ({"parentGrantDigest": ["u"]}, "malformed_delegation"),
        ({"parentGrantDigest": True}, "malformed_delegation"),
        ({"delegationChain": None}, "malformed_delegation"),
        ({"delegationChain": {}}, "malformed_delegation"),
        ({"parentGrantDigest": ""}, REASON_PARENT_MISMATCH),
        ({"delegationChain": []}, REASON_PARENT_MISMATCH),
    ],
    ids=[
        "digest_null",
        "digest_number",
        "digest_list",
        "digest_true",
        "chain_null",
        "chain_object",
        "digest_empty_string",
        "chain_empty_no_digest",
    ],
)
def test_binding_fields_of_the_wrong_type(parties, chain, fields, reason):
    a, b = parties["a"], parties["b"]
    g2 = _with_subject(a, _grant_intent(b.did), **fields)
    links = chain_links_for([chain["g1"], g2])
    assert _verify_all(_forge(b, links), b, [parties["root"].did]) == reason


def test_digest_spellings_of_the_right_hash_are_refused(parties, chain):
    a, b, g1 = parties["a"], parties["b"], chain["g1"]
    right = grant_digest(g1)
    extra = [("upper", right.upper(), "upper case"), ("pad", right + "=", "one '=' of padding")]
    for _, value, how in GEN._spellings(g1) + extra:
        assert value != right
        g2 = _with_subject(a, _grant_intent(b.did), parentGrantDigest=value)
        links = chain_links_for([g1, g2])
        assert _verify_all(_forge(b, links), b, [parties["root"].did]) == REASON_PARENT_MISMATCH, (
            how
        )
    g2 = _with_subject(a, _grant_intent(b.did), parentGrantDigest=right)
    assert _verify_all(_forge(b, chain_links_for([g1, g2])), b, [parties["root"].did]) is None


def test_both_bindings_on_one_grant_are_malformed(parties, chain):
    a, b, g1 = parties["a"], parties["b"], chain["g1"]
    nested = GEN._nested_chain(a, g1, _grant_intent(b.did))
    g2 = _with_subject(
        a, _grant_intent(b.did), parentGrantDigest=grant_digest(g1), delegationChain=nested
    )
    links = chain_links_for([g1, g2])
    assert _verify_all(_forge(b, links), b, [parties["root"].did]) == "malformed_delegation"


def test_an_older_embedded_chain_must_match_the_links_before_it(parties):
    root, root2, a, b = parties["root"], parties["root2"], parties["a"], parties["b"]
    g1 = root.sign(intent=_grant_intent(a.did), valid_seconds=3600)
    g1_other = root2.sign(intent=_grant_intent(a.did), valid_seconds=3600)
    under_other = _with_subject(
        a,
        _grant_intent(b.did),
        delegationChain=GEN._nested_chain(a, g1_other, _grant_intent(b.did)),
    )
    links = [GEN._link(g1, a.did, _grant_intent(b.did)), GEN._link(under_other, b.did, _read())]
    assert _verify_all(_forge(b, links), b, [root.did]) == REASON_PARENT_MISMATCH


def test_the_first_failing_link_decides(parties, chain):
    """Links are checked in order: a mismatch at link 2 wins over a malformed
    digest at link 3."""
    root, a, b, c = parties["root"], parties["a"], parties["b"], parties["c"]
    g1 = chain["g1"]
    loose = _with_subject(a, _grant_intent(b.did))
    bad = _with_subject(b, _grant_intent(c.did), parentGrantDigest=None)
    assert chain_binding_problem(chain_links_for([g1, loose, bad])) == REASON_PARENT_MISMATCH
    good = chain["g2"]
    assert chain_binding_problem(chain_links_for([g1, good, bad])) == "malformed_delegation"
    del root


def test_binding_runs_before_any_key_is_fetched(parties, chain):
    """A spliced chain whose root is a did:web is refused without a fetch."""
    b = parties["b"]
    links = chain_links_for(chain["b_chain"])
    links[1]["parentCredential"]["credentialSubject"]["parentGrantDigest"] = "u" + "A" * 46
    root = "did:web:root.example"
    links[0]["issuer"] = root
    links[0]["parentCredential"]["issuer"] = root

    def no_fetch(*_a, **_k):
        raise AssertionError("a key was looked up")

    forged = _forge(b, links)
    assert verify_delegation_chain(forged, trusted_root=[root], key_resolver=no_fetch) == (
        REASON_PARENT_MISMATCH
    )
    outcome = Verifier(allow_did_resolution=True).check_vouch_credential(
        forged, trusted_root=[root], key_resolver=no_fetch
    )
    assert outcome.valid is False
    assert outcome.reason == REASON_PARENT_MISMATCH


def test_a_tampered_grant_is_refused_either_way(parties, chain):
    b, root = parties["b"], parties["root"]
    leaf = b.sign(intent=_read(), parent_credential=chain["b_chain"])
    links = copy.deepcopy(leaf["credentialSubject"]["delegationChain"])
    links[0]["parentCredential"]["credentialSubject"]["intent"]["action"] = ["read", "delete"]
    assert _verify_all(_forge(b, links), b, [root.did]) == REASON_PARENT_MISMATCH
    links = copy.deepcopy(leaf["credentialSubject"]["delegationChain"])
    links[1]["parentCredential"]["credentialSubject"]["intent"]["action"] = "update"
    assert _verify_all(_forge(b, links), b, [root.did]) == "delegation_signature_invalid"


def test_a_link_without_its_grant_still_reads_as_unsigned(parties, chain):
    b, root = parties["b"], parties["root"]
    links = chain_links_for(chain["b_chain"])
    del links[1]["parentCredential"]
    assert _verify_all(_forge(b, links), b, [root.did]) == "delegation_link_unsigned"


# ---------------------------------------------------------------------------
# Fleet chains
# ---------------------------------------------------------------------------


def _fleet(parties):
    root, a, b = parties["root"], parties["a"], parties["b"]
    g1 = root.sign(intent=_grant_intent(a.did), valid_seconds=3600)
    g1_other = root.sign(intent=_grant_intent(a.did), valid_seconds=3600)
    g2 = a.sign(intent=_grant_intent(b.did), parent_credential=g1)
    leaf = b.sign(intent=_read(), parent_credential=grant_chain(g1, g2))
    roots = {root.did: root.get_public_key_multikey()}
    return g1, g1_other, g2, leaf, roots


def test_fleet_accepts_a_bound_chain(parties):
    g1, _, g2, leaf, roots = _fleet(parties)
    result = verify_delegated_chain([g1, g2, leaf], trusted_root=roots, replay_store=False)
    assert result.ok, result.reason
    assert presented_chain_problem([g1, g2, leaf]) is None


def test_fleet_refuses_a_digest_mismatch(parties):
    _, g1_other, g2, leaf, roots = _fleet(parties)
    result = verify_delegated_chain([g1_other, g2, leaf], trusted_root=roots, replay_store=False)
    assert not result.ok
    assert result.reason == "credential 1: delegation_parent_mismatch"


def test_fleet_refuses_a_first_credential_that_names_a_parent(parties):
    _, _, g2, leaf, _ = _fleet(parties)
    a = parties["a"]
    result = verify_delegated_chain(
        [g2, leaf], trusted_root={a.did: a.get_public_key_multikey()}, replay_store=False
    )
    assert result.reason == "credential 0: delegation_parent_mismatch"


def test_fleet_refuses_a_digest_that_is_not_a_string(parties):
    g1, _, _, leaf, roots = _fleet(parties)
    a, b = parties["a"], parties["b"]
    g2 = _with_subject(a, _grant_intent(b.did), parentGrantDigest={"u": 1})
    result = verify_delegated_chain([g1, g2, leaf], trusted_root=roots, replay_store=False)
    assert result.reason == "credential 1: malformed_delegation"


def test_fleet_reads_a_credential_without_a_digest_as_before(parties):
    """A device's action under a root grant, the original fleet shape."""
    root, a = parties["root"], parties["a"]
    from vouch.identity.fleet import enroll_device

    grant = enroll_device(root, device_did=a.did, action="read", target="calendar", resource=CAL)
    action = a.sign(intent=_read(), parent_credential=grant)
    roots = {root.did: root.get_public_key_multikey()}
    assert verify_delegated_chain([grant, action], trusted_root=roots, replay_store=False).ok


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


def test_cli_issues_a_grant_chain_and_signs_under_it(parties, _home, capsys):
    root, a, b, c = parties["root"], parties["a"], parties["b"], parties["c"]
    grant = _home / "grant.json"
    chain = _home / "chain.json"
    longer = _home / "chain-c.json"
    common = ["--action", "read", "--target", "calendar", "--resource", CAL]
    assert cli.main(["delegate", "--to", a.did, *common, "--out", str(grant), *_who(root)]) == 0
    assert isinstance(json.loads(grant.read_text()), dict)
    assert (
        cli.main(
            [
                "delegate",
                "--to",
                b.did,
                *common,
                "--parent",
                str(grant),
                "--out",
                str(chain),
                *_who(a),
            ]
        )
        == 0
    )
    handed = json.loads(chain.read_text())
    assert isinstance(handed, list) and len(handed) == 2
    assert handed[1]["credentialSubject"]["parentGrantDigest"] == grant_digest(handed[0])
    assert (
        cli.main(
            [
                "delegate",
                "--to",
                c.did,
                *common,
                "--parent",
                str(chain),
                "--out",
                str(longer),
                *_who(b),
            ]
        )
        == 0
    )
    assert len(json.loads(longer.read_text())) == 3
    capsys.readouterr()

    intent = json.dumps(_read(resource=CAL + "/events"))
    assert cli.main(["sign", intent, "--json", "--parent", str(longer), *_who(c)]) == 0
    credential = _home / "credential.json"
    credential.write_text(capsys.readouterr().out.strip())
    assert len(json.loads(credential.read_text())["credentialSubject"]["delegationChain"]) == 3

    assert cli.main(["verify", str(credential), "--trust", root.did]) == 0
    assert "VALID" in capsys.readouterr().out
    assert cli.main(["verify", str(credential), "--trust", parties["mallory"].did]) == 1
    capsys.readouterr()


def test_cli_refuses_a_lone_sub_grant_and_shows_a_spliced_chain(parties, _home, capsys):
    root, root2, a, b = parties["root"], parties["root2"], parties["a"], parties["b"]
    g1 = root.sign(intent=_grant_intent(a.did), valid_seconds=3600)
    g1_other = root2.sign(intent=_grant_intent(a.did), valid_seconds=3600)
    g2_other = a.sign(intent=_grant_intent(b.did), parent_credential=g1_other)
    lone = _home / "sub.json"
    lone.write_text(json.dumps(g2_other))
    intent = json.dumps(_read())
    assert cli.main(["sign", intent, "--json", "--parent", str(lone), *_who(b)]) == 1
    assert NAMES_PARENT_GRANT in capsys.readouterr().err

    spliced = _forge(b, chain_links_for([g1, g2_other]))
    path = _home / "spliced.json"
    path.write_text(json.dumps(spliced))
    assert cli.main(["verify", str(path), "--trust", root.did]) == 1
    out = capsys.readouterr().out
    assert "delegation_parent_mismatch" in out
    assert "not made under the grant before it" in out

    not_json = _home / "bad.json"
    not_json.write_text('"a string"')
    assert cli.main(["sign", intent, "--json", "--parent", str(not_json), *_who(b)]) == 1
    assert "not a grant" in capsys.readouterr().err


def test_signer_refuses_a_grant_back_to_someone_in_the_chain(parties):
    root, a, b, c = parties["root"], parties["a"], parties["b"], parties["c"]
    g1 = root.sign(intent=_grant_intent(a.did))
    g2 = a.sign(intent=_grant_intent(b.did), parent_credential=g1)
    handed = grant_chain(g1, g2)
    # Back to the root, back to an earlier holder, and to the signer itself.
    for back in (root.did, a.did, b.did):
        with pytest.raises(ValueError, match="delegation_cycle"):
            b.sign(intent=_grant_intent(back), parent_credential=handed)
    # A root grant naming its own issuer.
    with pytest.raises(ValueError, match="delegation_cycle"):
        root.sign(intent=_grant_intent(root.did))
    # Onward to someone new, and the leaf, are still issued.
    assert b.sign(intent=_grant_intent(c.did), parent_credential=handed)["proof"]
    assert b.sign(intent=_read(), parent_credential=handed)["proof"]
