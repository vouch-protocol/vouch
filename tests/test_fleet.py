"""
Tests for cross-device identity by per-device keys and delegation (vouch.identity.fleet).

The model: a root identity delegates scoped, time-bound authority to a device's
own DID; the device signs with its own key chained under that grant; a verifier
ties the device's action back to the trusted root. The device key never travels.
"""

import pytest

from vouch import AgentIdentity
from vouch.identity.fleet import DeviceRegistry, enroll_device, verify_delegated_chain


def _root_and_device():
    root = AgentIdentity("root.example")
    device = AgentIdentity()  # did:key minted on the device
    return root, device


def _signed_chain(root, device):
    grant = enroll_device(
        root,
        device_did=device.did,
        action="charge",
        target="api.bank",
        resource="https://api.bank/invoices",
    )
    action = device.sign(
        action="charge",
        target="api.bank",
        resource="https://api.bank/invoices/42",
        parent_credential=grant,
    )
    return grant, action


def test_enroll_and_verify_chain():
    root, device = _root_and_device()
    grant = enroll_device(
        root,
        device_did=device.did,
        action="charge",
        target="api.bank",
        resource="https://api.bank/invoices",
    )
    action = device.sign(
        action="charge",
        target="api.bank",
        resource="https://api.bank/invoices/42",
        parent_credential=grant,
    )
    result = verify_delegated_chain(
        [grant, action],
        trusted_root={root.did: root.public_key_jwk},
    )
    assert result.ok
    assert result.root_did == root.did
    assert result.leaf.issuer == device.did
    assert result.leaf.resource == "https://api.bank/invoices/42"


def test_untrusted_root_rejected():
    root, device = _root_and_device()
    grant = enroll_device(
        root,
        device_did=device.did,
        action="charge",
        target="api.bank",
        resource="https://api.bank/invoices",
    )
    action = device.sign(
        action="charge",
        target="api.bank",
        resource="https://api.bank/invoices/42",
        parent_credential=grant,
    )
    # No trusted root configured.
    result = verify_delegated_chain([grant, action], trusted_root={})
    assert not result.ok
    assert "trusted_roots" in (result.reason or "")


def test_wrong_device_issuer_rejected():
    root, device = _root_and_device()
    grant = enroll_device(
        root,
        device_did=device.did,
        action="charge",
        target="api.bank",
        resource="https://api.bank/invoices",
    )
    # A different device signs, not the one the grant authorized. The signer
    # refuses to chain it under a grant naming someone else ...
    impostor = AgentIdentity()
    with pytest.raises(ValueError, match="delegatee"):
        impostor.sign(
            action="charge",
            target="api.bank",
            resource="https://api.bank/invoices/42",
            parent_credential=grant,
        )
    # ... and the verifier rejects the impostor's credential presented after it.
    action = impostor.sign(
        action="charge",
        target="api.bank",
        resource="https://api.bank/invoices/42",
    )
    result = verify_delegated_chain([grant, action], trusted_root={root.did: root.public_key_jwk})
    assert not result.ok
    assert "delegatee" in (result.reason or "")


def test_resource_widening_rejected():
    root, device = _root_and_device()
    grant = enroll_device(
        root,
        device_did=device.did,
        action="charge",
        target="api.bank",
        resource="https://api.bank/invoices",
    )
    # Device tries to act outside the granted resource. sign enforces
    # narrowing at issue time, so signing itself raises.
    with pytest.raises(ValueError):
        device.sign(
            action="charge",
            target="api.bank",
            resource="https://api.bank/payouts",
            parent_credential=grant,
        )


def test_tampered_action_rejected():
    root, device = _root_and_device()
    grant = enroll_device(
        root,
        device_did=device.did,
        action="charge",
        target="api.bank",
        resource="https://api.bank/invoices",
    )
    action = device.sign(
        action="charge",
        target="api.bank",
        resource="https://api.bank/invoices/42",
        parent_credential=grant,
    )
    action["credentialSubject"]["intent"]["resource"] = "https://api.bank/invoices/evil"
    result = verify_delegated_chain([grant, action], trusted_root={root.did: root.public_key_jwk})
    assert not result.ok


def test_leaf_intent_policy():
    root, device = _root_and_device()
    grant = enroll_device(
        root,
        device_did=device.did,
        action="charge",
        target="api.bank",
        resource="https://api.bank/invoices",
    )
    action = device.sign(
        action="charge",
        target="api.bank",
        resource="https://api.bank/invoices/42",
        parent_credential=grant,
    )
    ok_result = verify_delegated_chain(
        [grant, action],
        trusted_root={root.did: root.public_key_jwk},
        require_action="charge",
    )
    assert ok_result.ok
    bad_result = verify_delegated_chain(
        [grant, action],
        trusted_root={root.did: root.public_key_jwk},
        require_action="refund",
    )
    assert not bad_result.ok


def test_did_key_root_resolves_without_trust_map_for_links():
    # Root is did:web (must be trusted explicitly); device is did:key (resolves).
    root, device = _root_and_device()
    grant = enroll_device(
        root,
        device_did=device.did,
        action="read",
        target="t",
        resource="https://x/y",
    )
    action = device.sign(
        action="read",
        target="t",
        resource="https://x/y/z",
        parent_credential=grant,
    )
    # Only the root key is supplied; the device link resolves from its did:key.
    result = verify_delegated_chain([grant, action], trusted_root={root.did: root.public_key_jwk})
    assert result.ok


# ---------------------------------------------------------------------------
# Device revocation
# ---------------------------------------------------------------------------


def test_revoked_device_did_rejected():
    root, device = _root_and_device()
    grant, action = _signed_chain(root, device)
    roots = {root.did: root.public_key_jwk}

    # Before revocation: valid. (Checked without remembering the action, so
    # the same action can be presented again below.)
    assert verify_delegated_chain([grant, action], trusted_root=roots, replay_store=False).ok

    # Revoke the device DID: the chain through it stops verifying.
    result = verify_delegated_chain([grant, action], trusted_root=roots, revoked={device.did})
    assert not result.ok
    assert "revoked" in (result.reason or "")


def test_revoked_grant_credential_id_rejected():
    root, device = _root_and_device()
    grant, action = _signed_chain(root, device)
    roots = {root.did: root.public_key_jwk}
    result = verify_delegated_chain([grant, action], trusted_root=roots, revoked={grant["id"]})
    assert not result.ok


def test_revoked_predicate_callable():
    root, device = _root_and_device()
    grant, action = _signed_chain(root, device)
    roots = {root.did: root.public_key_jwk}
    blocked = {device.did}
    result = verify_delegated_chain(
        [grant, action], trusted_root=roots, revoked=lambda i: i in blocked
    )
    assert not result.ok


def test_other_device_unaffected_by_revocation():
    root, device_a = _root_and_device()
    device_b = AgentIdentity()
    grant_b, action_b = _signed_chain(root, device_b)
    roots = {root.did: root.public_key_jwk}
    # Revoking device A does not affect device B's chain.
    result = verify_delegated_chain([grant_b, action_b], trusted_root=roots, revoked={device_a.did})
    assert result.ok


def test_device_registry():
    root, device = _root_and_device()
    grant, action = _signed_chain(root, device)
    roots = {root.did: root.public_key_jwk}

    registry = DeviceRegistry()
    registry.enroll(device.did, grant)
    assert registry.active_devices() == [device.did]
    assert verify_delegated_chain(
        [grant, action], trusted_root=roots, revoked=registry.is_revoked
    ).ok

    registry.revoke(device.did)
    assert registry.active_devices() == []
    assert not verify_delegated_chain(
        [grant, action], trusted_root=roots, revoked=registry.is_revoked
    ).ok


# ---------------------------------------------------------------------------
# Narrowing on action and target, not only resource
# ---------------------------------------------------------------------------


def _k8s_grant(root, device):
    return enroll_device(
        root,
        device_did=device.did,
        action="deploy",
        target="k8s.staging",
        resource="https://k8s.example/apps",
    )


@pytest.mark.parametrize(
    "action, target",
    [("deploy", "k8s.prod"), ("delete", "k8s.staging")],
)
def test_leaf_outside_granted_action_or_target_rejected(action, target):
    """The leaf is signed on its own (no parent_credential), so only
    verify_delegated_chain stands between it and the grant."""
    root, device = _root_and_device()
    grant = _k8s_grant(root, device)
    leaf = device.sign(action=action, target=target, resource="https://k8s.example/apps")
    result = verify_delegated_chain([grant, leaf], trusted_root={root.did: root.public_key_jwk})
    assert not result.ok
    assert "not within the granted" in (result.reason or "")


def test_leaf_within_granted_action_and_target_accepted():
    root, device = _root_and_device()
    grant = _k8s_grant(root, device)
    leaf = device.sign(
        action="deploy", target="k8s.staging", resource="https://k8s.example/apps/web"
    )
    result = verify_delegated_chain([grant, leaf], trusted_root={root.did: root.public_key_jwk})
    assert result.ok, result.reason


def test_device_cannot_sign_widened_action_under_grant():
    root, device = _root_and_device()
    grant = _k8s_grant(root, device)
    with pytest.raises(ValueError, match="non-expansion"):
        device.sign(
            action="delete",
            target="k8s.staging",
            resource="https://k8s.example/apps",
            parent_credential=grant,
        )


def test_the_leaf_action_is_used_once_and_grants_are_not_remembered():
    root, device = _root_and_device()
    grant, action = _signed_chain(root, device)
    roots = {root.did: root.public_key_jwk}
    assert verify_delegated_chain([grant, action], trusted_root=roots).ok
    again = verify_delegated_chain([grant, action], trusted_root=roots)
    assert not again.ok and again.reason == "this credential was already used"
    # A new action under the same grant is fine: the grant is not "used".
    second = device.sign(
        action="charge",
        target="api.bank",
        resource="https://api.bank/invoices/43",
        parent_credential=grant,
    )
    assert verify_delegated_chain([grant, second], trusted_root=roots).ok
    # An action signed under another grant is not presented under this one:
    # the chain it embeds ends at the grant it was signed under.
    _, elsewhere = _signed_chain(root, device)
    spliced = verify_delegated_chain([grant, elsewhere], trusted_root=roots)
    assert not spliced.ok
    assert spliced.reason == "credential 1: delegation_parent_mismatch"


def test_a_targetless_grant_in_a_fleet_chain_is_checked_as_a_grant():
    """A grant may leave out intent.target; the fleet verifier checks every
    credential above the leaf in the grant role."""
    import vouch

    root = vouch.Signer.from_keypair(vouch.generate_identity())
    device = vouch.Signer.from_keypair(vouch.generate_identity())
    grant = root.sign(
        intent={"action": "read", "resource": "https://api.example/x", "delegatee": device.did}
    )
    leaf = device.sign(
        intent={"action": "read", "target": "t", "resource": "https://api.example/x/1"},
        parent_credential=grant,
    )
    result = verify_delegated_chain(
        [grant, leaf], trusted_root={root.did: root.get_public_key_jwk()}, replay_store=False
    )
    assert result.ok, result.reason


def test_a_fleet_link_to_an_issuer_never_delegated_to_fetches_nothing(monkeypatch):
    """The grant above must name the next issuer before the verifier resolves
    that issuer's DID or fetches its status list."""
    from datetime import datetime, timezone

    import vouch
    from vouch.credential import build_vouch_credential
    from vouch.crypto import data_integrity
    from vouch.did import web as did_web
    from vouch.net import ssrf

    fetched = []

    def no_fetch(*args, **kwargs):
        fetched.append(args)
        raise AssertionError("nothing may be fetched")

    monkeypatch.setattr(did_web, "resolve_did_web_sync", no_fetch)
    monkeypatch.setattr(ssrf, "_resolved_ips", no_fetch)

    root = vouch.Signer.from_keypair(vouch.generate_identity())
    device = vouch.Signer.from_keypair(vouch.generate_identity())
    grant = root.sign(intent={**_INTENT, "delegatee": device.did})
    stranger = vouch.generate_identity()
    evil = build_vouch_credential(
        issuer_did="did:web:evil.example",
        intent=_INTENT,
        parent_grant_digest=vouch.grant_digest(grant),
        valid_from=datetime.strptime(grant["validFrom"], "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=timezone.utc
        ),
        valid_seconds=60,
        credential_status={
            "type": "BitstringStatusListEntry",
            "statusPurpose": "revocation",
            "statusListIndex": "0",
            "statusListCredential": "https://evil.example/status/1",
        },
    )
    signer = vouch.Signer.from_keypair(stranger)
    evil["proof"] = data_integrity.build_proof(
        evil, private_key=signer._raw_priv, verification_method="did:web:evil.example#key-1"
    )
    result = verify_delegated_chain(
        [grant, evil],
        trusted_root={root.did: root.get_public_key_jwk()},
        allow_did_resolution=True,
        replay_store=False,
    )
    assert fetched == []
    assert not result.ok
    assert "not the delegatee" in (result.reason or "")


_INTENT = {"action": "read", "target": "t", "resource": "https://api.example/x"}
