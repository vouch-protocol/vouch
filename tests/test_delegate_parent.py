"""vouch.delegate (the one-call helper) can pass a grant on: with ``parent_credential=``
it issues a sub-grant that names its parent by digest, and
``vouch.delegation.grants`` gives the delegatee the chain to hand on."""

from __future__ import annotations

import pytest

import vouch
from vouch import Signer, generate_identity, grant_chain, grant_digest

CAL = "https://calendar.example.com/team"


def _signer(domain: str):
    kp = generate_identity(domain)
    return kp, Signer(private_key=kp.private_key_jwk, did=kp.did)


def test_delegate_without_parent_is_a_root_grant():
    _, root = _signer("root.example.com")
    helper, _ = _signer("helper.example.com")
    grant = vouch.delegate(
        action="read", target="calendar", resource=CAL, to=helper.did, signer=root
    )
    assert "parentGrantDigest" not in grant["credentialSubject"]
    assert "delegationChain" not in grant["credentialSubject"]


def test_delegate_with_parent_names_the_parent_by_digest():
    _, root = _signer("root.example.com")
    mid, mid_signer = _signer("mid.example.com")
    leaf, _ = _signer("leaf.example.com")
    top = vouch.delegate(action="read", target="calendar", resource=CAL, to=mid.did, signer=root)
    sub = vouch.delegate(
        action="read",
        target="calendar",
        resource=CAL + "/a",
        to=leaf.did,
        signer=mid_signer,
        parent_credential=top,
    )
    assert sub["credentialSubject"]["parentGrantDigest"] == grant_digest(top)
    assert grant_chain(top, sub) == [top, sub]


def test_delegate_with_a_grant_chain_parent():
    _, root = _signer("root.example.com")
    mid, mid_signer = _signer("mid.example.com")
    leaf, leaf_signer = _signer("leaf.example.com")
    end, _ = _signer("end.example.com")
    top = vouch.delegate(action="read", target="calendar", resource=CAL, to=mid.did, signer=root)
    sub = vouch.delegate(
        action="read",
        target="calendar",
        resource=CAL + "/a",
        to=leaf.did,
        signer=mid_signer,
        parent_credential=top,
    )
    chain = grant_chain(top, sub)
    sub2 = vouch.delegate(
        action="read",
        target="calendar",
        resource=CAL + "/a/b",
        to=end.did,
        signer=leaf_signer,
        parent_credential=chain,
    )
    assert sub2["credentialSubject"]["parentGrantDigest"] == grant_digest(sub)
    assert len(grant_chain(chain, sub2)) == 3


def test_delegate_refuses_a_parent_that_names_someone_else():
    _, root = _signer("root.example.com")
    mid, _ = _signer("mid.example.com")
    _, stranger_signer = _signer("stranger.example.com")
    leaf, _ = _signer("leaf.example.com")
    top = vouch.delegate(action="read", target="calendar", resource=CAL, to=mid.did, signer=root)
    with pytest.raises(ValueError):
        vouch.delegate(
            action="read",
            target="calendar",
            resource=CAL,
            to=leaf.did,
            signer=stranger_signer,
            parent_credential=top,
        )


def test_delegate_refuses_to_widen_the_parent():
    _, root = _signer("root.example.com")
    mid, mid_signer = _signer("mid.example.com")
    leaf, _ = _signer("leaf.example.com")
    top = vouch.delegate(action="read", target="calendar", resource=CAL, to=mid.did, signer=root)
    with pytest.raises(ValueError):
        vouch.delegate(
            action="read",
            target="calendar",
            resource="https://calendar.example.com/other",
            to=leaf.did,
            signer=mid_signer,
            parent_credential=top,
        )
