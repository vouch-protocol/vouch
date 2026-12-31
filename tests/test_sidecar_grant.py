"""Signing under a grant through the sidecar (the N4 fix).

The sidecar takes the grant, or the grant chain, under the SDK's own field
names, builds the delegation links itself, and refuses an intent the grant
does not cover with the SDK's reason. Unknown fields and hand-built chains are
refused with a clear 400. An agent with no key in its process builds the
links with the public helper ``vouch.delegation_links``.
"""

import json
import urllib.request

import pytest

import vouch
from vouch.delegation.grants import delegation_links
from vouch.keys import generate_identity
from vouch.servers.sidecar import SidecarClient, SidecarError
from vouch.signer import Signer

import _go_sidecar  # noqa: E402

AGENT = "did:web:agent.example.com"
RS = "https://api.example.com/reports"


def _intent(action="read", resource=RS + "/1"):
    return {"action": action, "target": "reports", "resource": resource}


@pytest.fixture
def root():
    pair = generate_identity("root.example.com")
    return pair, Signer.from_keypair(pair)


def _grant(issuer, delegatee, parent=None):
    return issuer.sign(
        intent={"action": "read", "target": "reports", "resource": RS, "delegatee": delegatee},
        valid_seconds=3600,
        parent_credential=parent,
    )


def test_delegation_links_is_what_signing_builds(root):
    _, root_signer = root
    agent_pair = generate_identity("agent.example.com")
    grant = _grant(root_signer, AGENT)
    intent = _intent()
    links = delegation_links(grant, intent, AGENT)
    signed = Signer.from_keypair(agent_pair).sign(intent=intent, parent_credential=grant)
    assert links == signed["credentialSubject"]["delegationChain"]
    assert links[0]["issuer"] == root_signer.did and links[0]["subject"] == AGENT


def test_delegation_links_applies_the_signing_checks(root):
    _, root_signer = root
    grant = _grant(root_signer, AGENT)
    agent = Signer.from_keypair(generate_identity("agent.example.com"))
    for intent in (_intent("update"), _intent(resource="https://api.example.com/payroll")):
        with pytest.raises(ValueError) as from_signer:
            agent.sign(intent=intent, parent_credential=grant)
        with pytest.raises(ValueError) as from_helper:
            delegation_links(grant, intent, AGENT)
        assert str(from_helper.value) == str(from_signer.value)
    with pytest.raises(ValueError, match="not this signer"):
        delegation_links(grant, _intent(), "did:web:someone.else")
    with pytest.raises(TypeError):
        delegation_links(grant, "read", AGENT)


@pytest.fixture
def sidecar(tmp_path):
    with _go_sidecar.running(["--did", AGENT, "--key", "ephemeral"], str(tmp_path)) as url:
        yield url, SidecarClient(url, token="")


def _verifies_under(root_pair, url, credential):
    keys = _go_sidecar.get(url, "/pubkey")
    return vouch.verify(
        credential,
        public_key=keys["publicKeyMultibase"],
        # The sidecar signs with both keys by default.
        mldsa_public_key=keys["mldsa"]["publicKeyMultibase"],
        trusted_root=[root_pair.did],
        key_resolver=lambda did: root_pair.public_key_jwk if did == root_pair.did else None,
        replay_store=False,
        allow_did_resolution=False,
    )


def test_the_sidecar_signs_under_a_grant(sidecar, root):
    url, client = sidecar
    root_pair, root_signer = root
    grant = _grant(root_signer, AGENT)
    credential = client.sign(_intent(), parent_credential=grant)
    chain = credential["credentialSubject"]["delegationChain"]
    assert len(chain) == 1 and chain[0]["parentCredential"] == grant
    assert chain == delegation_links(grant, _intent(), AGENT)
    ok, passport = _verifies_under(root_pair, url, credential)
    assert ok, passport


def test_the_sidecar_takes_a_grant_chain(sidecar):
    url, client = sidecar
    root_signer = Signer.from_keypair(generate_identity("root.example.com"))
    mid_pair = generate_identity("mid.example.com")
    mid = Signer.from_keypair(mid_pair)
    g1 = _grant(root_signer, mid_pair.did)
    g2 = _grant(mid, AGENT, parent=g1)
    credential = client.sign(_intent(), parent_credential=vouch.grant_chain(g1, g2))
    assert len(credential["credentialSubject"]["delegationChain"]) == 2


def test_the_sidecar_refuses_what_the_grant_does_not_cover(sidecar, root):
    """The N4 attacks: an update and a read outside the resource, under a
    read-only grant, are refused (403) with the reason the SDK gives."""
    url, client = sidecar
    _, root_signer = root
    grant = _grant(root_signer, AGENT)
    for intent, reason in (
        (_intent("update"), "non-expansion rule"),
        (_intent(resource="https://api.example.com/payroll"), "resource-narrowing rule"),
    ):
        with pytest.raises(SidecarError) as refused:
            client.sign(intent, parent_credential=grant)
        assert refused.value.status == 403 and reason in refused.value.reason
    # A grant for another agent.
    other = _grant(root_signer, "did:web:other.example.com")
    with pytest.raises(SidecarError) as refused:
        client.sign(_intent(), parent_credential=other)
    assert refused.value.status == 403 and "not this signer" in refused.value.reason


def _raw(url, body):
    request = urllib.request.Request(
        url + "/sign",
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode().strip()


def test_parent_credential_under_the_python_name_is_refused(sidecar, root):
    url, _ = sidecar
    _, root_signer = root
    grant = _grant(root_signer, AGENT)
    status, text = _raw(url, {"intent": _intent(), "parent_credential": grant})
    assert status == 400 and "parentCredential" in text
    status, credential = _raw(url, {"intent": _intent(), "parentCredential": grant})
    assert status == 200 and credential["credentialSubject"]["delegationChain"]
    status, text = _raw(url, {"intent": _intent("update"), "parentCredential": grant})
    assert status == 403 and "non-expansion rule" in text


def test_unknown_fields_and_hand_built_chains_are_refused(sidecar, root):
    url, _ = sidecar
    _, root_signer = root
    grant = _grant(root_signer, AGENT)
    for extra in ({"parentCredentials": grant}, {"grant": grant}, {"did": AGENT}):
        status, text = _raw(url, {"intent": _intent(), **extra})
        assert status == 400 and "unknown field in the request" in text
    # Links the caller built are refused, even correct ones: the sidecar
    # builds them from the grant after checking the intent.
    links = delegation_links(grant, _intent(), AGENT)
    status, text = _raw(url, {"intent": _intent("update"), "delegationChain": links})
    assert status == 400 and "parentCredential" in text


def test_an_explicit_lifetime_must_be_above_zero(sidecar):
    """Release 4.0: left out means the sidecar's default; an explicit 0, a
    negative or a fraction is refused, never read as the default."""
    url, client = sidecar
    assert client.sign(_intent())["validUntil"]
    for bad in (0, -5, 1.5):
        with pytest.raises(SidecarError) as refused:
            client.sign(_intent(), valid_seconds=bad)
        assert refused.value.status == 400 and "greater than zero" in refused.value.reason
