"""
Specification rules, each checked directly: the Root of Trust proof and root
credential checks, the resource a signer must bind, the type and cryptosuite
of every proof in a proof set, the suspension bit, the binding of each grant
in an embedded chain to the grant before it, the limit a budget refusal
names, the fields every delegation link carries, and a grant checked on its
own.
"""

from __future__ import annotations

import copy
from typing import Any, Dict

import pytest

import vouch
from vouch.crypto import data_integrity
from vouch.identity.root_of_trust import (
    ACTION_ISSUE_AGENT_IDENTITY,
    build_agent_identity_credential,
    build_recognized_issuer,
    build_root_of_trust,
    generate_did_key_identity,
    verify_identity_chain,
)
from vouch.signer import Signer
from vouch.status.list import StatusList, build_status_list_entry

INTENT = {"action": "read", "target": "t", "resource": "https://api.example/x"}
STATUS_URL = "https://root.example/status/1"


def _signer() -> vouch.Signer:
    k = vouch.generate_identity()
    return vouch.Signer(private_key=k.private_key_jwk, did=k.did)


def _resigned(signer: Signer, credential: Dict[str, Any], purpose="assertionMethod", vm=None):
    unsigned = {k: v for k, v in credential.items() if k != "proof"}
    unsigned["proof"] = data_integrity.build_proof(
        unsigned,
        signer._raw_priv,
        vm or signer.verification_method_id(),
        proof_purpose=purpose,
    )
    return unsigned


# ---------------------------------------------------------------------------
# Root of Trust (Section 18.2)
# ---------------------------------------------------------------------------


@pytest.fixture
def rot():
    def make():
        return Signer.from_keypair(generate_did_key_identity())

    root, issuer, agent, other = make(), make(), make(), make()
    return {
        "root": root,
        "issuer": issuer,
        "other": other,
        "root_cred": build_root_of_trust(root, name="Root"),
        "recognition": build_recognized_issuer(
            root, issuer_did=issuer.did, recognized_actions=[ACTION_ISSUE_AGENT_IDENTITY]
        ),
        "identity": build_agent_identity_credential(
            issuer, subject_did=agent.did, attributes={"owner": "A"}
        ),
    }


def _chain(rot, identity=None, recognition=None, **kw):
    result = verify_identity_chain(
        identity or rot["identity"],
        recognition or rot["recognition"],
        trusted_root=rot["root"].did,
        **kw,
    )
    return result.ok, result.reason


def test_root_of_trust_proofs_must_be_for_assertion_by_the_issuer(rot):
    assert _chain(rot) == (True, None)
    root, issuer, other = rot["root"], rot["issuer"], rot["other"]
    recognition, identity = rot["recognition"], rot["identity"]
    assert _chain(rot, recognition=_resigned(root, recognition, "authentication")) == (
        False,
        "recognized_issuer_bad_proof_purpose",
    )
    assert _chain(rot, identity=_resigned(issuer, identity, "authentication")) == (
        False,
        "identity_bad_proof_purpose",
    )
    # Signed with the right key, but naming a method of another DID.
    elsewhere = other.verification_method_id()
    assert _chain(rot, recognition=_resigned(root, recognition, vm=elsewhere)) == (
        False,
        "recognized_issuer_vm_mismatch",
    )
    assert _chain(rot, identity=_resigned(issuer, identity, vm=elsewhere)) == (
        False,
        "identity_vm_mismatch",
    )


def test_a_supplied_root_credential_must_verify_be_self_issued_and_name_the_pinned_root(rot):
    root_cred, other = rot["root_cred"], rot["other"]
    assert _chain(rot, root_credential=root_cred) == (True, None)
    # It must verify.
    edited = copy.deepcopy(root_cred)
    edited["credentialSubject"]["name"] = "Someone else"
    assert _chain(rot, root_credential=edited) == (False, "root_proof_invalid")
    # It must be self-issued: another DID's credential about the root is refused.
    about_root = _resigned(other, dict(root_cred, issuer=other.did))
    ok, reason = _chain(rot, root_credential=about_root)
    assert ok is False and reason == "root_not_self_issued"
    # Its subject must be the pinned root: another root's own credential is refused.
    ok, reason = _chain(rot, root_credential=build_root_of_trust(other, name="Other"))
    assert ok is False and reason == "root_not_self_issued"


# ---------------------------------------------------------------------------
# Issuing: a credential binds one resource (Section 5.4.1)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("resource", ["missing", "", None, 5, ["https://api.example/x"], {}])
def test_no_credential_or_grant_is_issued_without_a_resource(resource):
    root = Signer.from_keypair(vouch.generate_identity(post_quantum=True))
    agent = _signer()
    intent = {k: v for k, v in INTENT.items() if k != "resource"}
    if resource != "missing":
        intent["resource"] = resource
    with pytest.raises(ValueError, match="resource"):
        root.sign(intent)
    with pytest.raises(ValueError, match="resource"):
        root.sign_post_quantum(intent)
    with pytest.raises(ValueError, match="resource"):
        root.sign(dict(intent, delegatee=agent.did))
    grant = root.sign(dict(INTENT, delegatee=agent.did))
    with pytest.raises(ValueError, match="resource"):
        agent.sign(intent, parent_credential=grant)


# ---------------------------------------------------------------------------
# Proof sets: each proof's type and cryptosuite (Section 13)
# ---------------------------------------------------------------------------


_UNSUPPORTED = "a proof uses an unsupported cryptosuite"
_SET_SHAPE = (
    "a proof set must be one eddsa-jcs-2022 proof and one proof of each post-quantum suite "
    "it carries"
)


@pytest.mark.parametrize("member", [0, 1])
@pytest.mark.parametrize(
    "field,value,reasons",
    [
        ("type", "Ed25519Signature2020", ("a proof is not a DataIntegrityProof",) * 2),
        # The Ed25519 proof re-labelled leaves a set with no eddsa-jcs-2022
        # proof. The ML-DSA-44 proof re-labelled as ML-DSA-65 meets a key of
        # another level, and the refusal names both levels.
        (
            "cryptosuite",
            "mldsa65-jcs-2024",
            (
                _SET_SHAPE,
                "the ML-DSA proof is ML-DSA-65 and the issuer's ML-DSA key is ML-DSA-44",
            ),
        ),
        # ML-DSA-87 is switched off, and the old composite suite is refused.
        ("cryptosuite", "mldsa87-jcs-2024", (_UNSUPPORTED,) * 2),
        ("cryptosuite", "hybrid-eddsa-mldsa44-jcs-2026", (_UNSUPPORTED,) * 2),
        ("cryptosuite", "eddsa-rdfc-2022", (_UNSUPPORTED,) * 2),
    ],
)
def test_each_proof_in_a_set_must_have_the_expected_type_and_cryptosuite(
    member, field, value, reasons
):
    k = vouch.generate_identity(post_quantum=True)
    signer = vouch.Signer(private_key=k.private_key_jwk, did=k.did, mldsa_keypair=k.mldsa_keypair())
    cred = signer.sign_post_quantum(INTENT)

    def run(c):
        return vouch.verify(
            c,
            signer.get_public_key_jwk(),
            mldsa_public_key=k.mldsa_keypair()[0],
            replay_store=False,
        )

    assert run(cred).valid
    changed = copy.deepcopy(cred)
    changed["proof"][member][field] = value
    outcome = run(changed)
    assert (outcome.valid, outcome.reason) == (False, reasons[member])


# ---------------------------------------------------------------------------
# Status: a set suspension bit refuses (Section 11.2)
# ---------------------------------------------------------------------------


def test_a_set_suspension_bit_refuses_and_a_clear_one_does_not():
    signer = _signer()
    lst = StatusList(status_list_id=STATUS_URL, status_purpose="suspension")
    idx = lst.allocate_index()
    cred = signer.sign(
        INTENT,
        credential_status=build_status_list_entry(
            status_list_credential=STATUS_URL, status_list_index=idx, status_purpose="suspension"
        ),
    )

    def run():
        listed = signer.sign_status_list(lst)
        return vouch.verify(
            cred, trusted_root=[signer.did], status_fetch=lambda url: listed, replay_store=False
        )

    assert run().valid
    lst.set_status(idx, True)
    outcome = run()
    assert outcome.valid is False
    assert outcome.reason == "suspended"
    lst.set_status(idx, False)
    assert run().valid


# ---------------------------------------------------------------------------
# Embedded chains: each grant is bound to the grant before it (Section 9.2)
# ---------------------------------------------------------------------------


def _two_grants():
    root, a, b = _signer(), _signer(), _signer()
    g1 = root.sign(dict(INTENT, delegatee=a.did))
    g2 = a.sign(dict(INTENT, delegatee=b.did), parent_credential=g1)
    leaf = b.sign(INTENT, parent_credential=[g1, g2])
    return root, a, b, leaf


def test_each_grant_of_an_embedded_chain_must_be_bound_to_the_grant_before_it():
    root, a, b, leaf = _two_grants()
    assert vouch.verify(leaf, trusted_root=[root.did], replay_store=False).valid
    chain = leaf["credentialSubject"]["delegationChain"]
    # A's grant to B, made under another grant from the root: genuine
    # signatures, bound to the wrong grant.
    other_root_grant = root.sign(dict(INTENT, delegatee=a.did))
    rebound = a.sign(dict(INTENT, delegatee=b.did), parent_credential=other_root_grant)
    spliced = [
        chain[0],
        dict(chain[1], parentCredential=rebound, parentProofValue=rebound["proof"]["proofValue"]),
    ]
    forged = b.sign(INTENT, delegation_chain=spliced)
    outcome = vouch.verify(forged, trusted_root=[root.did], replay_store=False)
    assert (outcome.valid, outcome.reason) == (False, "delegation_parent_mismatch")
    # The first grant must be a root grant: one that names a parent is refused.
    swapped = [
        dict(chain[1]),
        dict(chain[0]),
    ]
    # The signer refuses a chain that names a principal twice, so the
    # swapped chain is signed by hand.
    with pytest.raises(ValueError, match="delegation_cycle"):
        b.sign(INTENT, delegation_chain=swapped)
    forged = b.sign(INTENT)
    forged["credentialSubject"]["delegationChain"] = swapped
    del forged["proof"]
    forged["proof"] = data_integrity.build_proof(
        forged, private_key=b._raw_priv, verification_method=b.verification_method_id()
    )
    outcome = vouch.verify(forged, trusted_root=[root.did, a.did], replay_store=False)
    assert outcome.valid is False


# ---------------------------------------------------------------------------
# Budget refusals name the limit reached (Section 9.4)
# ---------------------------------------------------------------------------


def test_a_depth_budget_refusal_is_verifier_budget_exceeded():
    root, _, _, leaf = _two_grants()
    outcome = vouch.verify(leaf, trusted_root=[root.did], replay_store=False, max_depth=1)
    assert (outcome.valid, outcome.reason) == (False, "verifier_budget_exceeded")


def test_a_budget_refusal_names_the_limit_reached():
    root, _, _, leaf = _two_grants()
    outcome = vouch.verify(leaf, trusted_root=[root.did], replay_store=False, max_depth=1)
    assert outcome.reason == "verifier_budget_exceeded"
    assert outcome.limit == "depth"


# ---------------------------------------------------------------------------
# Delegation links carry intent, resource, validFrom, validUntil (Section 9.2)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("drop", ["intent", "intent.resource", "validFrom", "validUntil"])
def test_a_delegation_link_without_a_required_field_is_refused(drop):
    root, agent = _signer(), _signer()
    grant = root.sign(dict(INTENT, delegatee=agent.did))
    leaf = agent.sign(INTENT, parent_credential=grant)
    assert vouch.verify(leaf, trusted_root=[root.did], replay_store=False).valid
    chain = copy.deepcopy(leaf["credentialSubject"]["delegationChain"])
    if drop == "intent.resource":
        del chain[0]["intent"]["resource"]
    else:
        del chain[0][drop]
    forged = agent.sign(INTENT, delegation_chain=chain)
    assert vouch.verify(forged, trusted_root=[root.did], replay_store=False).valid is False


# ---------------------------------------------------------------------------
# A grant checked on its own (Section 5): only the caller says it is a grant
# ---------------------------------------------------------------------------


def test_a_grant_without_a_target_verifies_only_when_checked_as_a_grant():
    root, agent = _signer(), _signer()
    grant = root.sign({"action": "read", "resource": INTENT["resource"], "delegatee": agent.did})
    assert "target" not in grant["credentialSubject"]["intent"]
    as_leaf = vouch.verify(grant, trusted_root=[root.did], replay_store=False)
    assert as_leaf.valid is False
    assert "intent.target is missing" in (as_leaf.reason or "")
    as_grant = vouch.verify(grant, trusted_root=[root.did], replay_store=False, as_grant=True)
    assert as_grant.valid, as_grant.reason
    outcome = vouch.Verifier.verify(
        grant, trusted_root=[root.did], replay_store=False, as_grant=True
    )
    assert outcome.valid, outcome.reason


def test_checking_as_a_grant_still_needs_a_delegatee_or_a_target():
    root = _signer()
    action = root.sign(INTENT)
    no_target = copy.deepcopy(action)
    del no_target["credentialSubject"]["intent"]["target"]
    forged = _resigned(root, no_target)
    outcome = vouch.verify(forged, trusted_root=[root.did], replay_store=False, as_grant=True)
    assert outcome.valid is False
    assert "intent.target is missing" in (outcome.reason or "")


# ---------------------------------------------------------------------------
# The intent a signer accepts (Section 5.4.1)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "intent",
    [
        {"action": [], "target": "t", "resource": INTENT["resource"]},
        {"action": ["read", ""], "target": "t", "resource": INTENT["resource"]},
        {"action": "read", "target": [], "resource": INTENT["resource"]},
        {"action": "read", "target": ["t", ""], "resource": INTENT["resource"]},
        {"action": "read", "resource": INTENT["resource"], "delegatee": "agent-1"},
        {"action": "read", "resource": INTENT["resource"], "delegatee": "did:key:"},
        {"action": "read", "resource": INTENT["resource"], "delegatee": "did::abc"},
    ],
)
def test_a_signer_refuses_an_empty_scope_or_a_delegatee_that_is_not_a_did(intent):
    with pytest.raises(ValueError, match=r"intent\."):
        _signer().sign(intent)
